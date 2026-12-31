# Nodus DHT

Reference text of the distributed hash table (DHT) of Nodus as it is built in `nodus/src/kad/`. It is written for a reader who knows neither the plan it was built from nor any internal package name. Byte layouts, constants and names are copied from the source files named in each section; when text and source disagree, the source is right and the text is stale.

This document says what the source does. It says nothing about which node of which network runs it: the roll-out procedure is in [DEPLOY_RUNBOOK.md](DEPLOY_RUNBOOK.md) and the node layout in [ARCHITECTURE.md](ARCHITECTURE.md).

Source files (all under `nodus/src/kad/` unless a path is given):

| File | What it holds |
|---|---|
| `kad_record.h/.c` | the record: bytes, signature, checks, selection, life limit |
| `kad_store.h/.c` | the file `dht.db`: storing, reading, limits, offers |
| `kad_routing.h/.c` | the routing table, address groups, refresh target |
| `kad_lookup.h/.c` | the iterative lookup |
| `kad_wire.h/.c` | node-to-node messages |
| `kad_client_wire.h/.c` | client messages `dput` and `dget` |
| `kad_transport.h` | what the node needs from the session layer |
| `kad_node.h/.c`, `kad_node_client.c`, `kad_node_keep.c` | the node: holding, client operations, keeping copies |
| `kad_host.h/.c` | the glue to the real sessions, the chain role list and first contacts |
| `nodus/src/dht/nodus_dht.h`, `nodus/src/server/nodus_dht_backend.h` | the seam between the server core and the DHT |
| `nodus/src/dht/nodus_dht_ipc.h/.c`, `nodus/src/server/nodus_dht_backend_inproc.c`, `nodus_dht_backend_ipc.c` | the same seam in one process and across two |
| `nodus/src/server/nodus_partial_wipe.h/.c` | the start-up check of the data directory |

## 1. What the DHT does and who takes part

The DHT stores small signed records under 512-bit keys and finds them again. It is a post-quantum Kademlia: ids and keys are SHA3-512 values (64 bytes), distance is XOR, every record is signed with ML-DSA-87, and every message between nodes travels inside the encrypted, authenticated node-to-node session on port 4002.

- **Node id.** The id of a node is SHA3-512 of its ML-DSA-87 public key.
- **Who takes part.** Only holders of a chain role (validators and storage nodes, read from the chain's role list) take part. A node not on the role list is not put in the routing table, is not answered, and is not asked. The list is read again as the chain moves; a node that leaves it is removed (section 6).
- **Copies.** Each record is kept by the 8 nodes closest to its key (`KAD_K` = 8). The lookup asks 3 nodes at a time (`KAD_ALPHA` = 3).
- **Transport.** No DHT message travels over UDP. UDP port 4000 carries only `ping` and `pong` for the cluster heartbeat; any other UDP message is dropped (`nodus/src/server/nodus_server.c`, `handle_udp_message`). Every dial to another node is pinned to an expected id; a session whose peer proves another id is closed.
- **Clients.** Clients (wallets, the browser, `nodus-cli`) do not run lookups. They send `dput` or `dget` to the node they are connected to (section 9); that node runs the lookup and the store or read for them.

## 2. Keys and records

Source: `kad_record.h`, `kad_record.c`.

### 2.1 Two kinds

| Kind | Value | Meaning | Key |
|---|---|---|---|
| OWNED | `0x01` | one record per key; only its owner writes it | SHA3-512(`0x01` \|\| SHA3-512(owner public key) \|\| label) (129 bytes in) |
| OPEN | `0x02` | one entry per writer under one key; anyone may add an entry, each entry is signed by its writer | SHA3-512(`0x02` \|\| label) (65 bytes in) |

The label is 64 bytes chosen by the caller. The key and the writer are never carried in a record on the wire: the receiver recomputes the key from the kind, the label and the carried public key. The writer fingerprint is SHA3-512 of the carried public key.

### 2.2 The signed bytes

A record is signed over the bytes M, which are 214 fixed bytes followed by the body:

| Offset | Bytes | Field |
|---|---|---|
| 0 | 1 | version, `0x01` |
| 1 | 1 | kind |
| 2 | 64 | key |
| 66 | 64 | label |
| 130 | 64 | writer fingerprint |
| 194 | 8 | sequence number, big-endian |
| 202 | 8 | end time (Unix seconds), big-endian, 0 = no end |
| 210 | 4 | body length, big-endian |
| 214 | body length | body |

The signature is ML-DSA-87 over M with the FIPS 204 context string `nodus.dht.record.v1` (19 bytes, no terminating zero byte). The context is not part of M. A signature made for any other purpose does not verify as a record.

The record as stored and compared is R = M \|\| public key (2592 bytes) \|\| signature (4627 bytes). Its digest is SHA3-512(R).

### 2.3 Lifetimes and sizes

- Body: at most 4 MiB (4194304 bytes).
- Life limit at admission: the end time may be at most 30 days (2592000 s) after the admitting node's wall clock. An end time already passed is refused as expired.
- OWNED records whose writer has a chain name may carry "no end" (end time 0); the holder asks the chain whether the writer has a name. Without a name an OWNED record needs an end within the life limit. OPEN entries are always capped at 30 days, never "no end".
- A record is withdrawn by writing a newer one (higher sequence number) with an empty body; the writer's end time then decides how long the empty record stays.

### 2.4 Which version wins

Two versions of one record (same kind, key and writer) are ordered by, in this order:

1. higher sequence number;
2. later end time ("no end" is the latest);
3. greater R bytes compared as unsigned bytes (a proper prefix is smaller).

Every node that sees both versions picks the same one. A holder keeps only the best version it has seen.

### 2.5 CBOR form

On the wire a record is a CBOR map of 8 fields: `v` (version), `kd` (kind), `lb` (label), `pk` (public key), `seq`, `end`, `d` (body), `sig`. Decoding is strict: every field exactly once, no extra field, nothing after the map. `kad_wire.c` and `kad_client_wire.c` use the same record decoder.

### 2.6 What a node checks on a record

Admission (`kad_record_authentic`, `kad_life_check`, then the store): version and kind known; the key matches the one computed from kind, label and public key; the signature verifies; the end time is within the life limit and not passed; the body is at most 4 MiB; the per-owner and per-node limits of section 11 are respected; "no end" needs a chain name for the writer. A refusal carries one reason code (section 8.4).

Reading (`kad_record_check_read`): a record counts only if it is authentic, is the one that was asked for (kind, key and, when asked, writer) and has not ended.

## 3. Lookup

Source: `kad_lookup.h`, `kad_lookup.c`, `kad_routing.c`.

A lookup finds the 8 contacts closest to a 64-byte target. It asks 3 contacts at a time (`find node`, section 8.2), merges the contacts they return, and ends when the 8 closest seen have answered.

- **Result.** A lookup ends COMPLETE or CUT. It is CUT when it runs past its 10 seconds (the request time-out is 3 seconds, the dial included). A CUT lookup yields no closest set. A read that depends on one answers UNAVAILABLE with the reason "lookup cut"; a store answers NOT STORED with the same reason. A cut lookup is never turned into "nothing found".
- **Address groups on answers.** A lookup answer that names more than 3 contacts of one address group has the surplus dropped (`kad_answer_filter`), the same limit as in the table (section 4).
- Bounds: at most `KAD_LOOKUPS_MAX` = 32 lookups at once, of which a node gives clients at most `KAD_CLIENT_LOOKUPS` = 24; the routing table holds one entry per contact on the role list, at most `KAD_NODES_MAX` = 1152, and at most `KAD_REQUESTS_MAX` = 2048 find-node requests are outstanding at once (when full, the oldest request whose lookup has ended is given up).

## 4. The routing table

Source: `kad_routing.h`, `kad_routing.c`.

- 512 buckets (one per bit of distance), 8 contacts each. The buckets are a flat array; they are never split.
- A sender of a request is only a candidate. A contact enters a bucket after this node dialled it, pinned to its id, and it answered a `find node`. A candidate keeps its first 4 distinct addresses (`KAD_ADDRS_MAX`).
- A live contact is never replaced by a newcomer. There is no ping of the oldest contact and no replacement cache: the open session shows liveness.
- Removal: its session closed and one redial failed (a redialled session that closes again within 3 s before any answer counts as failed); two time-outs in a row (`KAD_TIMEOUTS_MAX` = 2); or it left the role list.
- Address groups: at most 3 contacts of one group in the whole table, at most 2 in one bucket, and the same 3 in one lookup answer. A group is the first 16 bits of the IPv4 address, or the first 8 bits when the first byte is one of 12, 17, 19, 38, 48, 56, 73, 53. Loopback and private addresses (127/8, 10/8, 172.16/12, 192.168/16) belong to no group and are not limited (`kad_addr_group`). Contacts are IPv4 only.
- Refresh: every 600000 ms a lookup is run for a target derived as SHA3-512 of the tag `nodus.dht.refresh` (17 bytes) \|\| node id \|\| bucket number (2 bytes, big-endian) \|\| round number (8 bytes, big-endian). The target is derived, not random, so a test repeats.

## 5. Storing a record

Source: `kad_node_client.c` (`put_new`, `put_finish`), `kad_node.c` (`node_admit`, `answer_store`).

A client's `dput` makes the node it is connected to:

1. check the record at once (authentic, life limit) and refuse before any lookup if it cannot be stored;
2. look up the 8 closest nodes to the key (the set C), the node itself included if it is among them;
3. send `store` (section 8.3) to each; the node itself admits the record locally;
4. correct: a holder that answered NEWER shows a newer version; the node accepts that only if it is a valid, live version of the same record and better by the order of section 2.4.

Answers to the client:

| Code | Name | Meaning |
|---|---|---|
| 1 | STORED | at least one node of C holds the record; the counts `ack` (holders that said STORED) and `n` (nodes asked) are given |
| 2 | STALE | a valid newer version exists; its sequence number is given. STALE takes precedence over STORED |
| 3 | NOT STORED | no node holds it; a reason is given (see below) |
| 4 | REFUSED | the record is not acceptable; a reason is given |

There is no threshold: one holder is enough for STORED, and the client is told the counts so it can judge. NOT STORED carries the lowest reason code among the refusals received; with no refusal at all the reason is "busy". A whole store ends after 20 s (`KAD_PUT_MS` = 20000), counted as "busy" if it is late.

## 6. Reading

Source: `kad_node_client.c` (`get_finish`), `kad_client_wire.h`.

A client's `dget` for one key makes the node look up C and send `get` (section 8.3) to the 8 nodes of C; it does not stop at the first answer. It then takes, per writer, the best version, and answers:

| Code | Name | Meaning |
|---|---|---|
| 1 | FOUND | at least one record passed the three checks (authentic, what was asked for, live) |
| 2 | EMPTY | at least 5 holders gave a usable "nothing" answer and none gave a record |
| 3 | UNAVAILABLE | not enough usable answers, or the lookup was cut |

- The result is computed only from the holders' answers. A holder's refusal to answer, an unreadable store or a time-out is not "nothing".
- EMPTY needs `KAD_Q` = 5 usable "nothing" answers out of 8. Fewer than 5 usable answers gives UNAVAILABLE with the reason NONE.
- An OWNED key has one record. An OPEN key has one entry per writer; it is read in pages of at most 2097152 bytes, in writer order, with a merge border: a page contains each writer's best version up to the border, and `more` is true when entries were left out or a holder had more. At most `KAD_CONTINUE_MAX` = 2 continuations are made on the node's own account inside one read (10 s, `KAD_CONTINUE_MS`); the client asks for the next page by sending `after` = the last writer of the page (`next`).
- A read ends after 30 s (`KAD_GET_MS` = 30000).
- A client that does not take its answers cannot keep another client from reading. The answers it has not taken (handed to the transport and still unsent, or waiting in the node's host) are not part of a read's room; they have a half of L25 of their own. When all clients' untaken answers together pass it, the session that has held untaken answers without a break for the longest time is ended (`kad_host.c`, `curb`), whatever it holds now, and the client connects again. A client begins to hold when its untaken bytes go from 0 to more than 0; taking a part does not make it younger, taking everything does. The order is a counter, not a clock. A client that is still taking its answers can be ended only when nobody who began earlier is left and later ones fill the half.
- A read may ask for one writer only (`w`).
- After answering, the node sends the best version to those of C that lacked it (correction), to nodes of C only.
- A false EMPTY is possible while a node set is split or several nodes restart together; it is accepted and not covered (section 14).

## 7. Keeping copies

Source: `kad_node_keep.c`, `kad_store.c`.

Nothing is cached outside the 8 closest nodes. Copies are kept by the following mechanisms; each starts a lookup first.

- **Republish.** Every record a node holds is offered to the others of its C once an hour (3600 s) plus a per-record offset (first 8 bytes of SHA3-512(node id \|\| key) modulo 600 s), so nodes do not all act in the same second.
- **Offer before sending.** Before a record travels, up to 64 digests are offered with `offer` (section 8.3). The answer per entry is HAVE (already held, and marked as received), WANT (send it), UNREADABLE or NEWER (the asked node holds a newer version, which the offering node will then fetch). Only WANT sends the record.
- **Transfer.** When a new contact enters the routing table, the node offers it the records for which this node was the closest of all it knew before the newcomer and the newcomer is among the 8 closest it knows now, this node counted (`kad_transfer_due`, `kad_routing.h`).
- **Hand-off and drop.** A node that is not among the 8 closest to a record deletes its copy only when 8 closer nodes are known to hold exactly that version (each answered HAVE or STORED). Until then it keeps it.
- **Maintenance.** At least every 24 hours (86400 s) a holder runs a full republish of each record it holds that no incoming message may postpone: the time moves only when the node's own run finishes, so a record that others keep offering is still maintained.
- **Expiry.** Expired records are removed by a sweep every 600000 ms (`KAD_SWEEP_MS`) and are never answered after their end.
- Bounds: `KAD_KEEP_JOBS` = 64 at once, `KAD_TRANSFER_JOBS` = 8, memory room for keeping `KAD_KEEP_ROOM` = 64 MiB, for a newcomer's transfer `KAD_NEWCOMER_ROOM` = 4 MiB.

## 8. Messages between nodes

Source: `kad_wire.h`, `kad_wire.c`, `kad_node.c`. All on the 4002 session, as CBOR frames.

### 8.1 Frame

`{"t": txn, "y": "q" | "r" | "e", "q": method, "a": args | "r": result}`. `y` = `q` request (arguments in `a`), `r` answer (result in `r`), `e` error (carries `q` and the map `{"code", "msg"}`). Decoding is strict (every field once, no extra field, nothing after the map). A frame of the new methods that does not decode closes the session. A request whose sender is not on the role list now (not only when the session opened) is not answered.

Methods are named `kfn`, `kst`, `kgt`, `kof`. Frames of the methods of the old DHT (`fn`, `fn_r`, `sv`, `fv`, `m_sv`, `get_batch`, `sub`, `unsub`, `ntf`) are dropped and the session stays open; the drop is logged at most once a minute per session.

A session that already has `KAD_SESSION_BUSY` = 32 stores waiting for the chain answers each further request with an error of code 9 ("busy", the refusal reason `KAD_WIRE_ERR_BUSY` of section 8.4). A node whose own store failed while answering a store answers with the error `NODUS_ERR_INTERNAL_ERROR` (code 8) and the message "store failed" (`kad_node.c`, `answer_store`); every other failure is "no answer" to the asker.

### 8.2 `kfn` find node

| Request `a` | Type | |
|---|---|---|
| `tg` | 64 bytes | target |
| `lp` | integer | the sender's own node-to-node port |

Answer `r`: `nodes`, up to 8 maps `id` (64 bytes), `ip` (string), `tp` (port).

### 8.3 `kst`, `kgt`, `kof`

`kst` store: request `rec` (the record map of section 2.5), `lp`. Answer `code` (1 STORED, 2 NEWER, 3 REFUSED), `rs` (reason, only with code 3), `rec` (the newer record, only with code 2).

`kgt` get: request `kd` (kind), `k` (key, 64 bytes), `lim` (byte limit, 1 to 2097152), `lp`, optional `w` (writer, 64 bytes), optional `af` (after this writer). Answer `code` (1 RECORDS, 2 NOTHING, 3 UNREADABLE), `recs` (array of record maps), `more` (boolean), `nx` (size of the next record, when `more`).

`kof` offer: request `kd`, `k`, `ofs` (up to 64 maps: `w` writer, `seq`, `end`, `dg` digest), `lp`. Answer `ans`: one byte per entry (1 HAVE, 2 WANT, 3 UNREADABLE, 4 NEWER).

### 8.4 Refusal reasons

The reason codes (one byte) in `rs` of a store answer and in the client answers:

| Code | Reason |
|---|---|
| 1 | invalid (`KAD_REASON_INVALID`: the record is not authentic by version, kind, writer fingerprint or signature) |
| 2 | key mismatch |
| 3 | expired |
| 4 | life too long |
| 5 | body too large |
| 6 | owner full |
| 7 | node full |
| 8 | chain unreadable |
| 9 | busy |
| 0x0A | lookup cut |

## 9. Messages with clients

Source: `kad_client_wire.h`, `kad_client_wire.c`, `nodus/src/server/nodus_server.c` (dispatch), `nodus/include/nodus/nodus.h`.

Clients reach their node on port 4001 (TCP) or the WebSocket entry, after the usual session authentication. Frames are CBOR.

- Request: `{"t", "y": "q", "q": "dput" | "dget", "tok", "a"}`. `t` must fit in 32 bits. `tok` is the 32-byte session token, or an empty byte string.
- Answer: `{"t", "y": "r", "q", "r"}`. Error: `{"t", "y": "e", "r": {"code", "msg"}}`; a frame that does not decode is answered with error code 7 (`NODUS_ERR_PROTOCOL_ERROR`) and message "malformed dput" or "malformed dget".

### 9.1 `dput`

Request `a`: `rec` (the record map, section 2.5). Answer `r`: `code` (1 STORED, 2 STALE, 3 NOT_STORED, 4 REFUSED, as in section 5), `ack`, `n`, `rs` (reason), `seq` (the newer sequence number, STALE only).

A client may send at most `KAD_HOST_PUTS_PER_MIN` = 60 stores a minute per session (`kad_host.h`); more are answered NOT_STORED with the reason "busy".

### 9.2 `dget`

Request `a`: `gets`, an array of 1 to 8 maps (`KAD_CW_MAX_GETS` = 8), each `kd`, `k`, optional `w`, optional `af`.

The node answers each get in its own frame, in any order, tagged by `i` (its position in `gets`): `code` (1 FOUND, 2 EMPTY, 3 UNAVAILABLE), `recs`, `more` (always present), `next` (only with `more`), `ok` (usable answers), `n` (nodes asked), and `rs` (only with code 3, reasons busy or lookup cut).

### 9.3 Library

`nodus_client_dput(client, rec, timeout_ms, out)` fills a `nodus_dput_result_t` (`outcome`, `stored_by`, `asked`, `reason`, `has_newer_seq`, `newer_seq`, `node_error`). `nodus_client_dget(client, reqs, n, now, timeout_ms, out)` fills one `nodus_dget_result_t` per request (`outcome`, `usable`, `asked`, `reason`, `node_error`, `recs`, `count`, `expired`, `more`, `next`, `frame`); `nodus_dget_results_free` frees them. COULD NOT (the zero value) means no answer was received; it is never read as EMPTY or STORED. Library timeouts used by the callers: dput 25000 ms, dget 35000 ms. The old calls (`put`, `get`, `get_all`, `get_batch`, `cnt_batch`, `listen`, `unlisten`, media calls) no longer exist.

### 9.4 `nodus-cli`

- `nodus-cli put [--open] [--seq N] [--ttl S] <key text> <value text>`: label = SHA3-512(key text); `--ttl` 1 to 2592000 (default 86400). Exit code 0 STORED, 2 STALE, 3 NOT STORED, 4 REFUSED, 5 COULD NOT, 1 usage or local failure.
- `nodus-cli get [--open] [--owner FP] [--writer FP] [--after FP] <key text>`: exit code 0 FOUND, 2 EMPTY, 3 UNAVAILABLE, 5 COULD NOT, 1 usage.
- `listen` is removed.

## 10. Joining

Source: `kad_host.c` (first contacts), `nodus/src/server/nodus_server.c`, `nodus/src/server/nodus_node_config.c`.

- **First contacts** come from the `persistent_peers` list of the network file, from the `persistent_peers` list of the node's own config file, and from `seed_nodes` entries written `id@ip:udp_port` (read as `id@ip:udp_port+4`, the chain port). An entry is `id@ip:chain_port`, with id = the hex of the first 32 bytes of the node's fingerprint.
- The node-to-node port to dial is the chain port minus 2 (`KAD_HOST_CHAIN_PORT_OFFSET`).
- The expected id of an entry is the one role-list id that begins with those 32 bytes. None or more than one: the entry is skipped. An entry without an id is not used.
- First contacts are tried again at every refresh round while the table holds fewer than 8 contacts. The node logs "role list of height N: X of Y first contacts are on it".
- While the table is not empty, the buckets are refreshed every 10 minutes (section 4); a node with no contact yet only retries its first contacts.
- With an empty data path the DHT runs in memory only. A combined server refuses to start if `dht.db` belongs to another node id.

## 11. Limits and constants

Each limit is a constant in the source file named. Values marked P are starting values: the operator confirmed them on 2026-12-23 after the load measurements in simulation, and they are measured again on the live nodes. The header of `kad_node.h` lists the same kind of constants in the lower modules (`KAD_REQUEST_MS`, `KAD_ADDRS_MAX`, `KAD_LOOKUP_MS`, `KAD_LOOKUPS_MAX`, `KAD_STORE_MAINTAIN_SEC`). The memory and work bounds that `kad_node.h` adds without a number from the design (`KAD_NAME_*`, `KAD_PUT_ROOM`, `KAD_PUT_CONN_ROOM`, `KAD_CLIENT_REQUESTS`, `KAD_CONNS_MAX`, `KAD_IDENTITIES_MAX`, `KAD_CORRECT_*`, `KAD_KEEP_*`, `KAD_TRANSFER_JOBS`, `KAD_NEWCOMER_ROOM`, `KAD_FIRST_MAX`) are described there as starting values too. Values not marked are decided values or values taken over from the earlier code (the per-owner and per-node limits, the body size, `KAD_Q`).

| Limit | Value | Source | |
|---|---|---|---|
| Copies per record, `KAD_K` | 8 | `kad_routing.h` | |
| Lookup parallelism, `KAD_ALPHA` | 3 | `kad_lookup.h` | |
| Body size | 4 MiB | `kad_record.h` | |
| Life limit | 30 days | `kad_record.h` | |
| Records per owner | 1000 and 16 MiB | `kad_store.h` | |
| Records per node | 100000 and 500 MiB (524288000 bytes); with the charge below the byte limit binds first | `kad_store.h` | |
| Charge of one record | body + 2592 + 4627 + 1024 (8243 for an empty body) | `kad_store.h` | |
| Reads | `KAD_Q` = 5; page 2097152 bytes | `kad_node.h`, `kad_store.h` | |
| Gets per `dget` | 8 | `kad_client_wire.h` | |
| Lookup, one find-node request | 10 s (`KAD_LOOKUP_MS`), 3 s (`KAD_REQUEST_MS`, dial included) | `kad_lookup.h`, `kad_routing.h` | P |
| Lookups at once; for clients | 32 (`KAD_LOOKUPS_MAX`); 24 of them (`KAD_CLIENT_LOOKUPS`) | `kad_lookup.h`, `kad_node.h` | P |
| Addresses kept per candidate; continuations per page | 4 (`KAD_ADDRS_MAX`); 2 (`KAD_CONTINUE_MAX`) | `kad_routing.h`, `kad_node.h` | P |
| Stores per minute per client connection | 60 | `kad_host.h` | |
| Requests in flight per node-to-node session | 32 (`KAD_SESSION_BUSY`) | `kad_node.h` | P |
| Gets in flight per client connection | 8 (`KAD_CONN_GETS`), 120 a minute per connection and per identity (`KAD_GETS_PER_MIN`) | `kad_node.h` | P |
| Room for reads in flight | 64 MiB (`KAD_READ_ROOM`, the first half of the 128 MiB of L25), reserve 8 pages (`KAD_READ_RESERVE`, 16 MiB), so 4 reads at a time | `kad_node.h` | P |
| Room for answers clients have not taken | 64 MiB for all clients together (`KAD_HOST_UNTAKEN_ROOM`, the second half of L25), at most 6 MiB under way to one client (`KAD_HOST_WINDOW`). Never counted against a read's room. Above it, the client session that has held untaken answers longest without a break is ended, until the sum is within the half; one WARN line each | `kad_host.h` | P |
| Room for stores in flight | 64 MiB (`KAD_PUT_ROOM`), 16 MiB per connection (`KAD_PUT_CONN_ROOM`) | `kad_node.h` | P |
| Time of a whole store, read, continuation | 20 s, 30 s, 10 s (`KAD_PUT_MS`, `KAD_GET_MS`, `KAD_CONTINUE_MS`) | `kad_node.h` | P |
| Wait for the chain's answer on a name | 5 s (`KAD_NAME_MS`); at most 256 waiting (`KAD_NAME_WAITS`), 32 MiB in all (`KAD_NAME_ROOM`), 8 MiB per peer (`KAD_NAME_PEER_ROOM`) | `kad_node.h` | P |
| Client operations at once, connections, identities | 512 (`KAD_CLIENT_REQUESTS`), 2048 (`KAD_CONNS_MAX`), 4096 (`KAD_IDENTITIES_MAX`) | `kad_node.h` | P |
| Correction | 10 s (`KAD_CORRECT_MS`), window 4 (`KAD_CORRECT_WINDOW`) | `kad_node.h` | P |
| Holder wait for one answer | 10 s (`KAD_HOLDER_MS`) | `kad_node.h` | P |
| First contacts | at most 64 (`KAD_FIRST_MAX`) | `kad_node.h` | P |
| Republish, sweep, refresh | 1 h + offset (`KAD_STORE_REPUBLISH_SEC`), 10 min (`KAD_SWEEP_MS`), 10 min (`KAD_REFRESH_MS`) | `kad_store.h`, `kad_node.h`, `kad_routing.h` | |
| Maintenance | 24 h (`KAD_STORE_MAINTAIN_SEC`) | `kad_store.h` | P |
| Offers | at most 64 digests (`KAD_STORE_OFFER_MAX`) | `kad_store.h` | |

## 12. The file `dht.db`

Source: `kad_store.h`, `kad_store.c`.

`<data_path>/dht.db`, SQLite, WAL mode, `synchronous=NORMAL`, `PRAGMA user_version=1`, stamped with the node id. A file of another version or another node id is not opened. There is no busy time-out. With an empty data path the store is `:memory:`.

Tables: `records` (kind, rkey, writer, seq, end_time, digest, charge, roff, t_pub, t_maint, label, pk, sig, body; primary key kind, rkey, writer), `totals`, `owners`, `meta`. Triggers keep the counters. Sequence and end time are stored as 8-byte big-endian blobs so SQLite compares them as numbers. Accounting is by growth (`kad_store.h`): a new row is checked for its count and its bytes; a replacement is checked only when its charge is larger than the stored row's, and then only for the growth; a replacement that does not grow is always admitted.

## 13. Processes

Combined `nodus-server` runs the DHT in its own process (`nodus_dht_backend_inproc.c`). In split mode the DHT runs in `nodus-storage`, which talks to `nodus-core` over `<data_path>/storage.sock` (`nodus_dht_backend_ipc.c`, `nodus/src/dht/nodus_dht_ipc.{h,c}`, preface version 2). Core, storage and witness of one node must be of the same release.

The seam (`nodus_dht_backend.h`) has the operations client_frame, inter_frame, session_opened, session_closed, name_answer, routing_snapshot, read_pending, tick, stop and close.

What the DHT needs from the server core is the host view `nodus_dht_host_t` (`nodus/src/dht/nodus_dht.h`): the node identity, `send_to_origin` (write one frame to the session of an origin, only while that session still has the same generation), `close_origin`, `unsent` (bytes written to a client session that have not left the node), `status` (chain id and height), `roles` (the chain's role list) and `ask_name` (does this fingerprint have a chain name). An origin is `{kind CLIENT or INTER, slot, generation}`; the generation keeps an answer from reaching a later occupant of a reused slot. The DHT opens with `nodus_dht_open_t` (`data_path`, `peer_port`, the first contacts).

IPC frames: `ds_origin`, `ds_ctl`, `ds_status`, `ds_roles`, `ds_name` (answer n: 1 has, 2 none, 3 cannot read), `ds_rt`, `ds_ack`. Of 960 origin slots, 128 are reserved for node-to-node sessions and 832 are for clients. With no storage process, a client DHT request is answered at once with `NODUS_DHT_NO_STORAGE_MSG` ("storage module not available") and error code 21 (`NODUS_ERR_UNAVAILABLE`).

The chain-name question (does this writer have a chain name, which "no end" needs) travels storage to core to witness, which answers from a read-only SELECT on `v2_names`; it is asynchronous and has three answers (has, none, cannot read).

Presence sync in core still receives the routing snapshot, at least every 30 s.

## 14. The start-up check

Source: `nodus_partial_wipe.h`, `nodus_partial_wipe.c`.

The marker `.witness_db_seen` is written once the chain database is open. If the marker is present and no chain database `witness_<32 lowercase hex>.db` is, the node refuses to start and logs what is missing and two ways out: restore the chain database, or delete the marker to rejoin from zero. A marker or directory that cannot be read also refuses. The sentinel `.bootstrap_in_progress` skips the check; no marker means start. `dht.db`, `nodus.db` and `channels.db` are not checked.

The old files `nodus.db` (with `-wal` and `-shm`) and `channels.db` are never opened by the current code; see the runbook for their removal.

## 15. Connect on the new DHT

Source: `web-wallet/connect/nc_core.h`, `nc_read.c`, `nc_wasm.c`.

Connect (the browser messaging part of the wallet) uses OWNED and OPEN records through the client messages above. Its labels are SHA3-512 of these strings:

| Record | Kind | Label string |
|---|---|---|
| profile | OWNED | `profile` |
| contact list | OWNED | `contactlist` |
| request box | OPEN | `<recipient fp>:requests` |
| salt agreement | OPEN | `<smaller fp>:<greater fp>:salt_agreement` |
| outbox day | OWNED by the sender | `outbox:<recipient fp>:<day>:<salt 64 hex>` |
| acknowledgement | OWNED by the recipient | `ack:<sender fp>:<salt 64 hex>` |
| group head, packet, record | OWNED | 64 bytes from `nc_group_addr` |
| group day bucket | OPEN | same function |

End times: profile and contact list use "no end" when the owner has a chain name, else the life limit minus one hour (`NC_LIFE_LIMIT_SEC`); request box and outbox 7 days (`NC_LIFE_WEEK_SEC`); group day bucket 7 days (`NC_GROUP_BUCKET_TTL`, `nc_group_net.h`; a replacement never ends before the version it replaces); acknowledgement and salt the life limit minus one hour. Group head, packet and record are signed with "no end" (`nc_wasm.c`, `group_end_ok` sets end 0), so a group owner without a chain name gets the status `no_name` and nothing is written. A withdrawal is an empty body with the same end.

Bodies that only the named people can open (byte tables in `nc_core.h`; code `nc_hpke.c`, `nc_requests.c`, `nc_salt.c`):

- **Request box.** One entry is 1,929 bytes: the tag `NDS.CREQ.v3` (16 bytes) and one HPKE seal (RFC 9180, Base mode, one message per key; ML-KEM-1024, HKDF-SHA384, AES-256-GCM) of a constant 329-byte plaintext, for a request and for an acceptance alike. The bound `info` names the tag, the writer and the recipient. The body has no sender field and no signature of its own: the sender is the record's checked writer. An empty body is a withdrawal.
- **Salt agreement.** One entry is 3,248 bytes: the tag `NDS.CSAL.v3` and two seals of the 32-byte salt, one for the writer and one for the other party. Each `info` names the tag, the writer, the other party and the party the seal is for, so a seal copied into the record of another pair does not open.
- **Still visible to a node and to anyone who reads the record:** the writer, the recipient's box (the label is computed from a public fingerprint), the time of the write by its sequence number and end, and whether an entry is present, withdrawn or in an older format. A request and an acceptance cannot be told apart by their bytes or length.
- Entries of Connect 0.1.184 and earlier (request bodies of 7,691 and 7,723 bytes; agreement packets of version 1 and 2) are recognised and never opened.
- **Contact list.** The value is a `CLST` blob (version 2): header, one Seal of the JSON list sent by the owner to the owner's own ML-KEM-1024 key, and the owner's ML-DSA-87 signature of the JSON. The Seal is method 3 (`enc_key_type`, byte 9 of the Seal, 3 = ML-KEM-1024; `dna_encrypt_message_raw_alg`). A reader opens method 3 only. A blob that parses and whose Seal says method 2 (round-3 Kyber, written by Connect 0.1.186 and earlier and by the old app) is recognised and never opened: the read is found with no entries and the flag `old_format` (`nc_contactlist_t`), and the next write of the list, from the contacts the device holds, is method 3 and numbered above the record read. Any other content that does not open stays unreadable and is never overwritten.
- **Outbox day.** The value is the offline-message blob of `dht_serialize_messages`; each message is a two-recipient Seal (the sender first, then the recipient), method 3. Connect builds nothing for a person whose profile has no ML-KEM key. A received message whose Seal says method 2 does not open and is dropped.
- **Profile.** Connect writes the `kyber_pubkey` field of the profile record as zero bytes. The field is inside the signed part, so it stays in the record.

Library limits: `NC_READ_MAX_PAGES` 64, `NC_READ_MANY_MAX` 8, `NC_SEQMEM_SLOTS` 64. The wasm export `nc_own_set` tells the core whether the account has a chain name and the sequence floor of its profile. The browser state carries the key `own` (`gen`, `profileSeq`, `profileEnd`, `listEnd`) and the state is reset once when `NETWORK_GENERATION` ('1', `ui/text.js`) changes.

## 16. What is adopted from which reference, and what differs

References: the Kademlia paper (Maymounkov and Mazières, 2002); S/Kademlia (Baumgart and Mies, 2007); the libp2p kad-dht specification (commit 78e75c6f); the IPFS routing specification (commit 3000be69); go-libp2p-kad-dht v0.42.2 and go-libp2p-kbucket v0.9.0; bee v2.8.2 (Swarm). The table below names the mechanism and the reference it comes from, not page or line numbers; the pages and lines of the references were taken from the approved design and were not read again for this document.

| Mechanism | Reference | Here |
|---|---|---|
| XOR distance, one id space for nodes and keys | paper | kept |
| 160-bit ids | paper | adapted: 512 bits, SHA3-512 |
| Node id = hash of the public key | S/Kademlia | kept |
| k-buckets, k entries | paper | kept, k = 8; no last-seen order, the open session gives liveness |
| k = 20, alpha = 3 or 10 | paper, libp2p | adapted: k = 8 and alpha = 3; the nodes are bonded servers |
| Oldest contact pinged before replacement | paper | not built; a live contact is never replaced, a dead one shows by a closed session or two time-outs |
| Contacts learned from every message | paper | adapted: a sender is a candidate until this node dialled it and it answered |
| Replacement cache, bucket splitting, routing tree | paper | not built (flat 512 buckets). A fixed bucket can keep a live newcomer out, so every republish, maintenance and hand-off runs a lookup |
| Bucket refresh | paper, libp2p | kept, every 10 minutes |
| PING | paper | not built |
| FIND_NODE returns the k closest | paper, IPFS | kept |
| Iterative lookup, alpha parallel | paper, libp2p | kept; a lookup cut by its time is no result |
| Random RPC id against forged answers | paper | adapted: authenticated session, transaction number |
| STORE to the k closest | paper, libp2p | kept; no threshold, the count is reported |
| Quorum on reads | libp2p | kept for reads (5); not for writes |
| FIND_VALUE stops at the first value | paper | not built: a record can be replaced and absence must be asked of all 8 |
| Collect, select the best, correct outdated nodes | libp2p, go | kept |
| Validate before storing and after fetching | libp2p, go | kept |
| Caching at the closest node that lacked it | paper | adapted: correction to the 8 nodes only |
| Expiry 24 hours (paper), 48 hours (go) | paper, go | adapted: signed end time up to 30 days; the 24-hour republish is done by every holder as maintenance |
| Hourly republish by holders, skipped if just received | paper | kept, offer first |
| Transfer to a new closest node | paper | kept, when the newcomer enters the table |
| Republish without lookups | paper | not built |
| Records only in known key spaces | IPFS | kept: two kinds, OWNED and OPEN |
| Join: insert a known node, look up own id, refresh | paper, IPFS | adapted: first contacts are authenticated against the role list and re-tried while the table holds fewer than 8 contacts; the buckets are refreshed every 10 minutes (a separate look-up of the node's own id is not described in the source read for section 10) |
| Admission by a trusted authority or by payment | S/Kademlia | kept in the form of the chain role and its bond |
| Lookups are iterative, not recursive | IPFS | kept between nodes; a client hands its lookup to its node |
| Proof that a lookup finds the closest nodes and that data survives while one of the closest nodes lives through a republish interval | paper | taken over as an assumption, not proven for this design: fixed buckets, admission by role list and records that live longer than a day differ from the paper's setting |
| Client and server mode | libp2p | kept: server = role holder; a client's lookups run on its node |
| Servers verified before entering a table | IPFS | kept |
| IP diversity filter, 3 per group, 2 per bucket | IPFS, go | kept; non-public addresses exempt; IPv4 only |
| Provider records | libp2p, go | adapted: the OPEN kind with signed bodies, paged reads and a signed end time |
| Signed sender addresses | S/Kademlia | adapted: the session authenticates the sender |
| Crypto puzzles, sibling list, disjoint lookup paths | S/Kademlia | not built; admission is by chain role and bond |
| Invalid request closes the stream | IPFS | kept for the new methods; frames of the removed old methods are dropped and the session stays |
| Offer before sending | bee pull sync | added: otherwise a record of up to 4 MiB goes to 8 nodes every hour |
| Hand-off and drop | paper (copies die at 24 hours) | added: a holder outside the closest 8 deletes its copy when 8 closer nodes hold the exact version |
| Limits per owner and per node | none | added, with refusal when full |
| Refresh targets and republish offsets derived by hash | paper (random) | added, so tests repeat |

## 17. What is known not to be covered

- Node-wide denial-of-service defence: the limits of section 11 bound memory and concurrency; they are not a proof against a role holder that misbehaves on purpose. What one or several colluding role holders can do to a lookup is not quantified.
- "No end" records: a writer with a chain name can fill room with records that never end; the per-owner and per-node limits bound it. This is open on the testnet and on the list of things to settle before the mainnet.
- False EMPTY under a split of the node set, or when several nodes restart at once: accepted.
- Convergence on fixed buckets is shown by tests, not proven; the paper's proof that data survives while one of the closest nodes lives rests on its routing tree.
- Change notices (`listen`) and media chunks are not built on this DHT; they are to be added later.
- A second node for Connect, to confirm a store, is not built.
- Work on the node list is separate.
- The byte order of the signed record (section 2.2) is a new layout with no reference counterpart; an independent check on 2026-12-22 found the encoding unambiguous and the signature context conforming to FIPS 204. Neither the signed bytes nor the context names a network, so a record signed for one network verifies on another that uses this format.
- The limits marked P in section 11 are starting values; real internet delay was not measured.
- Not compared with this design because they were not read when it was written: pages 1 and 13 of the Kademlia paper; the provider store, the dual DHT, the "optimistic provide" and the network-size estimator of go-libp2p-kad-dht; the peer diversity filter of go-libp2p-kbucket beyond its function list; pages 1 to 3 and 7 to 10 of the S/Kademlia paper (introduction, background and evaluation).
- Not built: ping of the oldest contact, replacement cache, bucket splitting, republish without lookups.
- The rule that wall posts expire after 30 days is not built.
