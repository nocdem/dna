# Merkle Direction Convention (Server <-> Client)

This describes the retained SHA3-512 RFC 6962 verifier convention. It does
not establish a current UTXO inclusion proof against the chain's global root
or CometBFT app hash.

## Current source and RPC scope

- Server verifier: `nodus_witness_merkle_verify_proof` in
  `nodus/src/witness/nodus_witness_merkle.c`.
- Client verifier: `dnac_merkle_verify_proof` in
  `dnac/src/ledger/merkle_verify.c`.
- Client conversion and conditional verification: `dnac/src/nodus/tcp_client.c`.
- UTXO response: `dnac_utxo_answer_send` in
  `nodus/src/witness/nodus_witness_handlers.c`.

Both proof builders, `nodus_witness_merkle_build_proof` and
`nodus_witness_merkle_build_tx_proof`, are deleted. The latter read
`committed_transactions` for the deleted `dnac_history` RPC; it was not the
UTXO composite-leaf builder. The old `rfc6962_path` / `reverse_proof`
construction helpers are also absent.

The [root-layout K3 decision](../../../docs/plans/decisions/2026-09-25-root-layout-round.md)
removed the legacy five-input root and its UTXO proof builder. Current
`dnac_utxo` proof fields remain on the wire with depth 0, empty siblings,
zero positions and an all-zero root. The client starts with
`utxo.verified = false` and enters its anchored verification branch only
for a nonempty bounded proof and a matching-height verified anchor. This
response therefore does not run that proof branch.

## RFC 6962 domain tags

- `leaf_hash(d) = SHA3-512(0x00 || d)`
- `inner_hash(L, R) = SHA3-512(0x01 || L || R)`

The retained verifiers take a 64-byte digest and apply the leaf tag internally.
For the conditional UTXO client path, that digest comes from
`dnac_utxo_compute_leaf_hash`: the 340-byte untagged composite includes
`unlock_block` as its final u64 little-endian field, matching
`nodus_witness_merkle_leaf_hash`. This UTXO preimage does not describe the
deleted transaction-proof builder's input.

## Sibling order and directions

Server representation uses a flat sibling buffer (`depth * 64` bytes) and
`uint32_t positions`. The verifier walks leaf to root: bit `i` and sibling
slot `i` describe the same level, with level 0 nearest the leaf.

```c
if (positions & (1u << i))
    inner_hash(sib, cur, parent);  // sibling LEFT
else
    inner_hash(cur, sib, parent);  // sibling RIGHT
```

The old construction helpers collected root-to-leaf paths and reversed both
siblings and direction bits before verification. That is historical builder
behavior; current source retains the verifier rather than those builders.

## Client conversion (`dnac_merkle_proof_t`)

The conditional conversion copies each 64-byte sibling and sets:

```c
proof.proof_length = (int)e->proof_depth;
proof.directions[i] = (uint8_t)((e->proof_positions >> i) & 1u);
```

The client uses `directions[i] == 1` for sibling LEFT and the other branch
for sibling RIGHT, matching the server's bit convention. Its retained legacy
anchored wrappers separately compare the proof root to the anchor's state/transaction
root and verify the anchor; hash-path equality alone is insufficient.

For a genuine single-leaf RFC 6962 tree, depth 0 means the expected root is
`leaf_hash(digest)`. The RPC's depth-0/all-zero-root placeholder is a separate
degraded response and is not evidence of a single-leaf proof or app-hash binding.
