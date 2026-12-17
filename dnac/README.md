# DNAC — Nodus Chain Client Library

**Version:** v0.22.5 (`dnac/include/dnac/version.h`)

DNAC is the **client side** of **Nodus Chain** (formerly "DNA Chain") — the
post-quantum UTXO blockchain whose coin is NODUS, a public testnet since
30 September 2026. This library builds wallets and transactions and talks to
the validators. It does **not** run consensus: the chain's consensus is
embedded in `nodus-server`.

> **⚠ Transfers on the testnet.** The live (version-3) chain accepts only
> multi-leg **envelope** transactions. This library's transaction builders
> produce the older DNAC transaction format described below, and nothing under
> `dnac/` or `messenger/` builds an envelope yet — so `dna-connect-cli dna send`
> and the other building commands cannot move NODUS on the testnet. Today a
> transfer is made with the web wallet (`web-wallet/`) or with
> `nodus-cli v2-envelope spend` (`nodus/README.md`).

The chain is implemented in three layers of the monorepo:

| Layer | Location | Contents |
|---|---|---|
| **Client** (this directory) | `dnac/` | Wallet, UTXO management, TX builders, witness RPC client, client-side chain verification |
| **Canonical codecs** | `shared/dnac/` | Wire formats compiled byte-identical into both the client (`libdna`) and the validator (`libnodus`); also the CometBFT port (`cmt_*`, validator side only; v0.38.27, with the v0.38.26 block-time median kept for blocks below the HF-11 height) |
| **Consensus** | `nodus/src/witness/` | The validator embedded in `nodus-server`: Ledger V2 engine + CometBFT host (see `nodus/README.md`) |

## Features (client-side)

- **UTXO model** with per-token UTXO tracking and multi-token balances
- **Dilithium5 (ML-DSA-87) signatures** — NIST Category 5, post-quantum
- **Witness-only architecture** — all chain state lives on the BFT
  witnesses; the wallet syncs via RPC (`dna sync`), no DHT storage of
  chain state
- **TX builders** for every type of the older DNAC transaction format
  (not accepted as a transfer by the version-3 testnet — see the note at
  the top): SPEND, BURN,
  TOKEN_CREATE, STAKE, UNSTAKE, DELEGATE, UNDELEGATE,
  VALIDATOR_UPDATE, CHAIN_CONFIG (committee-voted hard-fork parameters —
  **R3 W4-C delta 2, operator "kaldır" 2026-09-18:** parameter id 1
  (`MAX_TXS_PER_BLOCK`) is RETIRED from the governed set and refused
  unconditionally by the witness's vote rules; a block's capacity is
  bytes and units only now (cometbft's own `Block.MaxBytes`, the meter
  policy's per-block byte/unit budgets, and the engine's own derived
  memory ceiling on envelope-scratch allocation — never a governed
  count). **tokenomics-v3 P2 (2026-09-24):** parameter id 3
  (`INFLATION_START_BLOCK`) is RETIRED the same way — the per-block mint
  it scheduled is deleted, and both the witness's vote rules and this
  library's mirror (`dnac/src/transaction/verify.c`) refuse it. Id 4
  (TARGET_ACTIVE_COUNT) is unaffected; ids never renumber and a retired
  id is never reused. **dnac 0.18.13 / nodus 0.20.3:** a CHAIN_CONFIG
  proposal is accepted only for a parameter the RUNNING consensus reads
  — the one list is `dnac_cfg_param_read_by_consensus`
  (`dnac/include/dnac/dnac.h`), consumed by both the witness's scalar
  rules and this library's mirror: ids 4 and 5 at 0.20.3 (the full
  list today is given at the end of this item). Id 2
  (`BLOCK_INTERVAL_SEC`) is refused — the Comet lane's block pace is a
  compile-time node setting and never reads it — but it is NOT retired:
  the number and its [1, 15] definition stay, and a consensus that reads
  the block interval makes it votable again (decision
  `docs/plans/decisions/2026-09-23-height-activated-upgrades-before-testnet.md`
  item 1). Already-committed id-2 rows stay readable. **HF-1 (dnac 0.18.12 /
  nodus 0.19.80):** id 5 `GAS_PRICE_RAW_PER_UNIT`
  (`DNAC_CFG_GAS_PRICE_RAW_PER_UNIT`, range [0, `DNAC_CFG_MAX_GAS_PRICE`
  = 1 000 000] raw per declared gas unit, 0 = rule off) — the witness
  refuses an envelope with a non-SYSTEM leg that pays less than
  `max(units × price, floor)` from the row's effective height; the
  mirror in `verify.c` applies the same range. Id 6
  `TOKEN_CREATE_FEE_RAW` (final pre-testnet wipe W-C) is on the read list
  too. **HF-2 (2026-09-30, design
  `docs/plans/2026-09-30-gov-weight-netzero-design.md` rev 2):** id 7
  `HF2_ACTIVE` (`DNAC_CFG_HF2_ACTIVE`, value EXACTLY
  `DNAC_CFG_HF2_ACTIVE_ON` = 1 — a one-way switch, 0 and every other
  value refused by both the witness's scalar rules and the `verify.c`
  mirror; ERGONOMIC grace). From the row's effective height the witness
  weighs a CHAIN_CONFIG approval by VOTING POWER (approving power > 2/3
  of the governing committee's, power = stake / 10^8) instead of by seat
  count, and a block whose touched domain's root nets to zero is applied
  instead of halting every node; no row = both rules as before.
  **HF-3 (2026-10-02, design
  `docs/plans/2026-10-01-hf3-comet-block-bounds-design.md` rev 3; decision
  `docs/plans/decisions/2026-10-01-hf3-comet-only-block-bounds.md`):** id 8
  `HF3_ACTIVE` (`DNAC_CFG_HF3_ACTIVE`, value EXACTLY
  `DNAC_CFG_HF3_ACTIVE_ON` = 1 — the same one-way switch, 0 and every
  other value refused by both the witness's scalar rules and the
  `verify.c` mirror; ERGONOMIC grace); `DNAC_CFG_PARAM_MAX_ID` 7 → 8.
  From the row's effective height the witness bounds a block by the
  cometbft consensus params only — the 2 MiB envelope-byte bound is not
  checked, the global unit budget and every quota-0 domain's unit budget
  are unbounded, a declared `res_max_total_units` above `INT64_MAX` is
  refused, and the block proposal itself is checked for the gas price and
  for already-committed envelopes; no row = every rule as before. No wire
  change for wallets: the transaction format, the fee rule they pay and
  the ruleset pins are unchanged. **HF-4 (dnac 0.19.5 / nodus 0.23.10,
  design `docs/plans/2026-10-02-onchain-names-design.md` rev 4; decision
  `docs/plans/decisions/2026-10-02-onchain-names.md`):** id 9
  `RULESET_GEN2` (`DNAC_CFG_RULESET_GEN2`) — the rule-set upgrade vote:
  its value domain is EXACTLY `DNAC_CFG_RULESET_GEN2_D2`
  (`0x44dfbe7ad3c75adf` = 4962894749133920991 — the first 8 bytes of a
  SHA3-512 over the tag `NDS.RSGEN.v1`, the generation number 2, the
  generation-2 SYSTEM and CORE ruleset hashes and
  `DNAC_RULESET_SWITCH_SPEC_VERSION` = 1, top bit cleared), so the vote
  names the rule set it switches to; ERGONOMIC grace. From the row's
  effective height H the validators judge every block under rule-set
  generation 2 (SYSTEM v7 / CORE v5), whose CORE adds op 8
  NAME_REGISTER (on-chain names). Ids 10-13 `NAME_PRICE_3P` /
  `NAME_PRICE_4P` / `NAME_PRICE_5P` / `NAME_PRICE_6P` — the price, in raw
  units, of a 3- / 4- / 5- / 6+-character name; range
  [`DNAC_CFG_MIN_NAME_PRICE`, `DNAC_CFG_MAX_NAME_PRICE`] = [10^8, 10^15]
  raw = [1, 10 000 000] NODUS; compiled no-row defaults
  `DNAC_NAME_PRICE_3P_DEFAULT` … `_6P_DEFAULT` = 1 000 / 500 / 100 / 1
  NODUS; ERGONOMIC grace. `DNAC_CFG_PARAM_MAX_ID` 8 → 13. The `verify.c`
  mirror applies only the SCALAR half (id 9 = exactly D2; ids 10-13 the
  range): the witness's stateful rules — id 9 single use, HF-2 active at
  the vote, H−1 not an epoch boundary; ids 10-13 only while generation 2
  judges the vote — need chain state this library does not have. Two
  inline helpers in `dnac.h` are the one definition the validator and
  every client share: `dnac_name_bytes_ok(name, len)` (3..36 bytes —
  `DNAC_NAME_MIN_LEN` / `DNAC_NAME_MAX_LEN` — each `a-z` or `0-9`,
  uppercase refused, a name made only of `0-9a-f` with length ≥
  `DNAC_NAME_HEXLIKE_MIN_LEN` = 8 refused; 1 legal / 0 refused) and
  `dnac_name_price_for_len(p[4], len)` (the monotonic fold of the four
  tiers: 3 = max(P3..P6), 4 = max(P4..P6), 5 = max(P5, P6), 6+ = P6; 0
  outside 3..36). Nothing under `dnac/` builds a NAME_REGISTER — it is a
  version-3 envelope (`nodus-cli name register`, `nodus/README.md`).
  **Nodus EVM / HF-5 (dnac 0.20.0 / nodus 0.24.0, design
  `docs/plans/2026-10-04-nodus-evm-chain-integration-design.md` rev 3 §8-§9;
  decisions `docs/plans/decisions/2026-10-04-nodus-evm-domain.md`,
  `2026-10-05-hf-numbering-evm-hf5.md`):** id 14 `EVM_ACTIVE`
  (`DNAC_CFG_EVM_ACTIVE`) — the vote that registers the EVM domain and
  switches SYSTEM / CORE to rule-set generation 3 at the end of block
  H−1; its value domain is EXACTLY `DNAC_CFG_EVM_ACTIVE_D`
  (`0x029f47596864d407` = 188948158701949959 — the first 8 bytes of a
  SHA3-512 over the tag `NDS.EVMACT.v1`, the EVM generation and its base,
  the generation-3 SYSTEM / CORE / EVM (ruleset v2) ruleset hashes, the
  EVM manifest hash, `DNAC_EVM_ACTIVATION_SPEC_VERSION` = 1 and the
  compiled EVM constants — since Kurultay #9 (2026-10-06) the last one is
  the EVM address width, 32 — top bit cleared). ⚠ That literal is SELF-DERIVED by the
  implementing agent (`shared/dnac/tests/nodus_evm_activation_oracle.py`), not an
  independent pin (`dnac.h` comment above the define); the validator
  re-derives it on every start of an EVM build. SAFETY grace. Id 15
  `EVM_BLOCK_GAS_LIMIT` (`DNAC_CFG_EVM_BLOCK_GAS_LIMIT`) — the bound on a
  block's summed declared EVM gas and the EVM block environment's
  GASLIMIT: range [`DNAC_CFG_MIN_EVM_BLOCK_GAS`,
  `DNAC_CFG_MAX_EVM_BLOCK_GAS`] = [10^6, 10^9], no-row default
  `DNAC_EVM_BLOCK_GAS_LIMIT_DEFAULT` = 30 000 000 — all three PLACEHOLDERS
  until the measurement gate; SAFETY grace. `DNAC_CFG_PARAM_MAX_ID` 13 →
  15. The `verify.c` mirror (`verify_chain_config_rules`, cases
  `DNAC_CFG_EVM_ACTIVE` / `DNAC_CFG_EVM_BLOCK_GAS_LIMIT`) applies only the
  SCALAR half — id 14 = exactly D, id 15 the range; the witness's stateful
  rules (id 14 single use, HF-2 and HF-3 active, a non-zero gas price
  active, the registry at generation 2, H−1 not an epoch boundary, H ≥
  the chain's initial height + 256) need chain state this library does
  not have. Nothing under `dnac/` builds an EVM transaction — it is a
  version-3 envelope (`nodus-cli evm`, `nodus/README.md`; the web wallet's
  smart-contract panel, `web-wallet/README.md` "Smart contracts").
  Id 16 `RULESET_GEN_STORAGE` (storage reward v1's generation-4 vote) is
  **RETIRED by HF-6 slice 8c** the id-1 way: off the list, refused by the
  witness's vote rules and by this library's mirror for every value, its
  vote literal deleted; the number is never reused. Id 17
  `DELEGATE_NAME_REQUIRED` (HF-8: EXACTLY 1, ERGONOMIC grace; votable once
  generation 2 judges the vote) is on the list. **HF-6 slice 8c (design
  `docs/plans/2026-10-03-hf5-validator-owner-stake-design.md` rev 6 §8,
  §8.1; name khan 2026-10-13):** id 18 `RULESET_GEN_ROLES`
  (`DNAC_CFG_RULESET_GEN_ROLES`) — the rule-set generation-4 vote
  (storage + the validator owner/node roles): EXACTLY
  `DNAC_CFG_RULESET_GEN_ROLES_D` (D4 = 0x642af9b4bf735409 =
  7217855907516077065 — generation 4 is SYSTEM v10 / CORE v9: HF-6 D2 /
  Kurultay #18 and the payer binding, design §2 "ÖDEYİCİ BAĞLAMA"
  2026-10-13, under which a multisig funding leg of an owner operation
  must be the owner's own vault), ERGONOMIC grace; the witness's stateful rules
  (single use, no param-16 row at any height, HF-2 active, judged under
  generation exactly 3, neither H−1 nor H an epoch boundary) need chain
  state the `verify.c` mirror does not have — it applies exactly-D4. **HF-6 slice 8a
  (design `docs/plans/2026-10-03-hf5-validator-owner-stake-design.md` rev 6
  §8; decisions `docs/plans/decisions/2026-10-08-kurultay-14-hf6-summary.md`
  K5 / K9, `2026-10-09-kurultay-16-hf6-storage-summary.md` khan 3 and
  "4 ok"):** id 19 `STAKE_MIN` (`DNAC_CFG_STAKE_MIN`) — the bond floor of
  a generation-4 validator STAKE: range [`DNAC_HF6_STAKE_MIN_MIN`,
  `INT64_MAX`] raw = [100 000 NODUS, the int64 ceiling], no-row default
  `DNAC_HF6_STAKE_MIN_DEFAULT` = 2 000 000 NODUS; id 20 `POWER_CAP_BPS`
  (`DNAC_CFG_POWER_CAP_BPS`) — the largest share of counted voting power
  one validator of a generation-4 (ruleset-2) validator set may hold:
  range [`DNAC_CFG_MIN_POWER_CAP_BPS`, `DNAC_CFG_MAX_POWER_CAP_BPS`] =
  [500, 3000] basis points, no-row default 3000, read at each validator
  set's epoch start; id 21 `STORAGE_BOND` (`DNAC_CFG_STORAGE_BOND`) — the
  EXACT bond of a storage registration: range
  [`DNAC_HF6_STORAGE_BOND_MIN`, `DNAC_HF6_STORAGE_BOND_MAX`] = [100 000,
  1 000 000] NODUS, no-row default 1 000 000 NODUS (an existing
  registration keeps the bond it paid). All three ERGONOMIC grace, no
  single-use rule, votable only while rule-set generation 4 judges the
  vote. `DNAC_CFG_PARAM_MAX_ID` 17 → 21. The `verify.c` mirror
  applies the three ranges (id 19's upper end checked on the value
  itself); "generation 4 judges the vote" is the witness's. With no
  19 / 20 / 21 row every reader answers the compiled default, so a chain
  without the votes behaves exactly as before. **HF-7 P1d (design
  `docs/plans/2026-09-11-nodus-ledger-snapshot-design.md` §10.2 item 1,
  §10.11; decision `docs/plans/decisions/2026-10-20-kurultay-27-hf7-p1-summary.md`
  khan B / C; the name is ours):** id 22 `RULESET_GEN_ROOTS`
  (`DNAC_CFG_RULESET_GEN_ROOTS`) — the rule-set generation-5 vote (the
  roots generation: SYSTEM root v6, DomainHead v2, GLOBAL v2 with the
  replay leg, the replay relation and the whole-block expiry window):
  EXACTLY `DNAC_CFG_RULESET_GEN_ROOTS_D` (D5 = 0x6f4c60640dd57094 =
  8019891019285098644, the independent oracle
  `shared/dnac/tests/hf7_vote_oracle.py`, owner K8 — generation 5 is
  SYSTEM v11 / CORE v10, generation 4's descriptors with only the version
  moved; D5 binds the 720-block expiry window only, never the node-local
  mempool window 100), ERGONOMIC grace (720 blocks); the witness's
  stateful rules (single use, HF-2 active, judged under generation
  exactly 4, neither A−1 nor A an epoch boundary) need chain state the
  `verify.c` mirror does not have — it applies exactly-D5.
  `DNAC_CFG_PARAM_MAX_ID` 21 → 22. A build that overrides
  `DNAC_HF6_FOUNDATION_OWNER` must pass that owner's D5 as well
  (`-DDNAC_CFG_RULESET_GEN_ROOTS_D`, test builds only).
  The read list is defined by `dnac_cfg_param_read_by_consensus` in
  `dnac/include/dnac/dnac.h`; it includes later parameters 23 (`MLDSA_ACTIVE`),
  24 (`RULESET_GEN_TRIE`) and 25 (`STORAGE_COPIES`). Check each parameter's
  scalar and stateful rules before proposing a vote.
- **Explicit committed fee** on the wire (v2 header) with a min-fee
  gate. **Since tokenomics-v3 P2 every fee goes to the chain's REWARD
  POOL** (`supply_tracking.reward_pool`) — it is neither burned nor paid
  to the block's proposer; the pool pays the stakers (below). Only an
  explicit BURN's `burn_amount` leaves circulation.
- **Rewards (tokenomics-v3 P2).** No coin is ever minted: genesis reserves
  a fixed pool (`reward_pool_initial`, 200M NODUS by default — Rule P.2:
  allocations + self-stake + pool = total supply) and every fee refills
  it. At each epoch boundary `pool >> 16` is shared among the validators
  of the ended epoch in proportion to their voting power; a validator that
  missed the participation bar forfeits its whole share, delegators
  included. Inside a share the validator keeps the part earned by its own
  bond plus its commission; delegators share the rest by their stake as
  it stood when that epoch's validator set was chosen (the frozen balance
  copy the set was built from — stake keeps earning until it leaves the
  voting power, and a withdrawal is locked long past that, so money
  cannot be pulled out, used and put back within an epoch). Rewards accrue on the
  chain and are paid as ordinary spendable coins every
  `payout_interval_epochs` boundaries (24 by default — a payday), including
  to a delegator that has since left. Every rounding remainder stays in
  the pool.
- **Staking parameters.** For rule-set generation 4 and later, the self-bond
  must meet chain-config parameter 19 `STAKE_MIN` (compiled default 2M NODUS)
  and not exceed `INT64_MAX` raw; up to 32 validators are seated, chosen by the
  highest self-stake + delegations as frozen one boundary earlier (status
  and the 2-epoch tenure read live); others wait bonded but unseated.
  A validator's bond is locked 84 epochs after it leaves the set, a
  delegator's withdrawal 12 epochs after its stake leaves voting power
  (the same lock for everyone). A validator may exit even with
  delegators — at graduation every delegation is returned automatically,
  locked 12 epochs. Under generation 4 and later, a consensus key is
  permanently reserved after its first registration, including after
  graduation; registering another validator requires a fresh consensus key.
  New delegations need at least 100 NODUS; a partial
  withdrawal must leave 0 or at least 100 NODUS; up to 2048 delegators
  per validator. Commission is capped at 50%; an increase takes effect
  at the first epoch boundary at least two epochs after the request block;
  a decrease takes effect at once.
- **Lock-aware coin selection** — the wallet skips UTXOs still inside
  their post-UNSTAKE cooldown (`unlock_block`), so it never builds a
  transaction consensus is guaranteed to reject
- **Memo support** (up to 255 bytes), **name resolution** (send to a DNA
  name, auto-resolved to a fingerprint), **replay prevention**
- **Client-side verification** — Merkle inclusion proofs, block/anchor
  verification, chain-definition decoding (`src/ledger/`). The UTXO leaf
  the client recomputes (`dnac_utxo_compute_leaf_hash`) is 340 bytes
  since the root-layout round (dnac 0.18.11): nullifier ‖ owner(128,
  NUL-padded) ‖ amount u64 LE ‖ token_id ‖ tx_hash ‖ output_index u32 LE
  ‖ **unlock_block u64 LE** — byte-identical to the node's
  `nodus_witness_merkle_leaf_hash`. A current witness sends every
  `dnac_utxo` entry with a depth-0 proof and an all-zero root (the
  legacy state root it anchored to is deleted), so wallets store coins
  unverified, as they already did: no code installs a verified anchor.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                dna-connect-cli  `dna` group                 │
│   (DNA Chain commands live in the unified messenger CLI —   │
│    messenger/cli/cli_dna_chain*.c; no separate binary)      │
└─────────────────────────────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────┐
│  libdna (+ libdnac.a)                                       │
│  wallet · TX builders · witness RPC client (dnac/src/)      │
└─────────────────────────────────────────────────────────────┘
                             │  Nodus client SDK (T2, TCP 4001)
                             ▼
┌─────────────────────────────────────────────────────────────┐
│  WITNESS CLUSTER (nodus-server, embedded witness)           │
│  epoch validator set · cometbft consensus on TCP 4004       │
│  authoritative UTXO set + block storage                     │
└─────────────────────────────────────────────────────────────┘
```

All chain RPCs ride the authenticated Nodus client connection (Tier 2,
TCP 4001; AES-256-GCM after an ML-KEM-1024 or Kyber1024 round-3 key
exchange) as `dnac_*` verbs — spend, utxo, history, ledger/ledger-range,
block/block-range, tx, committee, delegations, validator-list, roster,
supply, token queries, fee info. Consensus itself — the ported CometBFT
v0.38.27 rounds (propose → prevote → precommit → commit, more than 2/3 of
the voting power of the epoch's validator-set snapshot) — runs between
validators on TCP 4004.

## Building

DNAC has **no standalone runtime**. Its sources are compiled directly
into `libdna.so` by the messenger build:

```bash
cmake -S messenger -B messenger/build && cmake --build messenger/build -j$(nproc)
```

That is the build to run; `dnac/CMakeLists.txt` still defines a separate
`libdnac.a` plus test binaries, but the project does not build that tree and
the library needs nothing from it. The CLI's `dna` command group below is compiled in
only when a `dnac/build/libdnac.a` is already present at messenger
**configure** time (`messenger/cli/CMakeLists.txt`); a default build leaves
it out.

## CLI Commands

All DNA Chain commands are subcommands of `dna-connect-cli dna`:

```bash
# Identity & info
dna-connect-cli dna info                    # Wallet info, address, connection, balance
dna-connect-cli dna address                 # Wallet address (fingerprint)
dna-connect-cli dna query <name|fp>         # Lookup identity by name or fingerprint

# Wallet
dna-connect-cli dna balance                 # Native balance
dna-connect-cli dna balance-of <name|fp>    # Balance of another address
dna-connect-cli dna utxos                   # List UTXOs
dna-connect-cli dna send <name|fp> <amount> [memo]
dna-connect-cli dna sync                    # Sync wallet from the witnesses

# History & inspection
dna-connect-cli dna history [n]             # Transaction history
dna-connect-cli dna tx <hash>               # Transaction details
dna-connect-cli dna lookup-tx <hash>        # Fetch raw TX from witnesses
dna-connect-cli dna parse-tx <file>         # Decode a serialized TX

# Tokens
dna-connect-cli dna token-create <name> <symbol> <supply>
dna-connect-cli dna token-list
dna-connect-cli dna token-info <id|symbol>

# Staking & governance
dna-connect-cli dna stake ...               # Become a validator (self-bond)
dna-connect-cli dna unstake ...
dna-connect-cli dna delegate ...
dna-connect-cli dna undelegate ...         # version-3 chain: the released coin is LOCKED
                                            # until L(h) + 12 epochs (L = the boundary where the
                                            # stake leaves voting power: next boundary + 2 epochs
                                            # since P3; tokenomics-v3 P2-10)
dna-connect-cli dna validator-update ...    # Commission change (max 50%; an increase waits 2 epochs)
dna-connect-cli dna validator-list
dna-connect-cli dna delegations
dna-connect-cli dna committee               # Current committee

# Genesis (operator)
dna-connect-cli dna genesis-prepare / genesis-create / genesis-submit

# Network
dna-connect-cli dna witnesses               # Show witness servers
```

Amounts on the CLI are raw base units (10^8 raw = 1 NODUS).

The building commands (`send`, `token-create`, `stake`, `unstake`,
`delegate`, `undelegate`, `validator-update`, `genesis-*`) produce the
older DNAC transaction format, which the version-3 testnet does not accept
(note at the top). The read-only commands have not been re-verified against
the testnet.

## Wallet Address

The wallet address is the **SHA3-512 hash of the Dilithium5 public
key** — 64 bytes, 128 hex characters, identical to the DNA Connect
identity fingerprint.

## Transaction Format (older DNAC format, v2 — since v0.17.1)

This is the format this library builds. The version-3 chain does not
accept it as a transfer: there, every entry that is not a multi-leg
envelope is classified as a genesis CLAIM
(`nodus/src/witness/nodus_witness_v2_produce.c`,
`nodus_witness_v2_classify_entry`).

Canonical layout: `dnac/src/transaction/serialize.c`; the shared tx-hash
preimage implementation is `shared/dnac/tx_wire.c::dnac_txw_legacy_tx_hash`
(one implementation for client AND witness).

```
HEADER (82 bytes)
  version:       u8 = 2 (DNAC_PROTOCOL_VERSION)
  type:          u8 (DNAC_TX_*)
  timestamp:     u64 (LE on wire, BE in preimage)
  tx_hash:       bytes[64] (SHA3-512 over the preimage)
  committed_fee: u64 BE — the fee this TX pays, explicit on the wire
BODY
  inputs:   nullifier[64] + amount + token_id[64]
  outputs:  version + recipient_fp[129] + amount + token_id[64]
            + seed[32] + memo_len + memo
  balance rule: sum(inputs) == sum(outputs) + committed_fee
  witnesses: 32B id + Dilithium5 sig + timestamp + pubkey
  signers (1..4): Dilithium5 pubkey + signature
  type-specific appended fields (STAKE / DELEGATE / CHAIN_CONFIG / ...)
  optional chain_def trailer (genesis TX only)
```

**Preimage domain separator (SEC-06):** `"DNAC_TX_V2\0"` — all preimage
integers big-endian. **Min-fee gate:** non-GENESIS TXs need
`committed_fee >= DNAC_MIN_FEE_RAW` (0.01 DNAC); the witness rejects
before signature verification.

### Transaction type map

| Type | Meaning | Status |
|---|---|---|
| 0..10 (except 8) | GENESIS(0), SPEND(1), BURN(2), TOKEN_CREATE(3), STAKE(4), DELEGATE(5), UNSTAKE(6), UNDELEGATE(7), VALIDATOR_UPDATE(9), CHAIN_CONFIG(10) | live |
| 8 | was CLAIM_REWARD — retired in the v0.16 reward redesign | reject |
| 11 (SHIELDED) | shielded transfer (STARK) | assigned, **unconditional reject** until activation |
| 12 / 13 (SHIELD / UNSHIELD) | shielded entry/exit (Wire V3 only) | assigned, **unconditional reject** |
| 14 / 15 / 16 | — | **burned — never reuse** |

Types 14, 15 and 16 are permanently unassigned. 14 was reserved and never
allocated; 15 and 16 were `V2_SCHEDULE` / `V2_READY`, the Ledger V2
activation governance types, removed with the activation ceremony in
season O15J Faz 3. The witness rejects all three by name
(`nodus/src/witness/nodus_witness_verify.c`) and the client serializer
refuses every type above 11 — the same freeze that already covers
SHIELD/UNSHIELD. Recycling a burned id would let an old signed
transaction be reinterpreted under a new meaning.

**CHAIN_CONFIG(10) is "live" on the LEGACY wire only.** On a version-3
(Ledger V2 / cometbft) chain the classifier treats every type-10 body as
a CLAIM and refuses it (`nodus_witness_v2_classify_entry`,
`nodus/src/witness/nodus_witness_v2_produce.c:75-80`) — a version-3
chain's chain-config change is a single-leg SYSTEM CHAIN_CONFIG
**envelope** instead (call v2, 41 bytes; `auth_kind` 2, committee
approvals by seat against the resolved snapshot — D-16 rev 7, W4-CC),
built and submitted by `nodus-cli chain-config propose` (collects
committee approvals over the network, verbs 40-41) or, offline, by
`nodus-cli v2-envelope chain-config --keys <dirs>`. Neither builder is
part of `dna-connect-cli` / `libdna` — both live in `nodus/tools/
nodus-cli.c`. See `nodus/README.md`'s test table (D-16 rev 7 row) and
`nodus/docs/ARCHITECTURE.md`'s W4 section for the wire and the
responder.

## Ledger V2 (the live chain)

The Nodus Chain testnet runs the **Ledger V2** architecture: a
domain-partitioned state model, multi-leg envelope transactions and the
literal C port of CometBFT v0.38.27 as consensus (blocks below the HF-11
height keep the v0.38.26 block-time median). The consensus side lives
entirely in `nodus-server` (see [`../nodus/README.md`](../nodus/README.md)).
There is no V1 chain any more and no migration from it: the testnet started
from a fresh genesis on 30 September 2026. On the client side:

- the canonical V2 codecs (envelope, claims, pools) live in `shared/dnac/`
  and compile into `libdna`;
- the CometBFT port (`shared/dnac/cmt_*`) compiles into `libnodus` only;
  its block, vote and commit codecs are CometBFT's own proto3 forms, with
  SHA3-512 / ML-DSA-87 / 32-byte addresses as the substitutions;
- the older DNAC transaction format above is still what this library
  builds; Wire V3 (types 11/12/13) is defined but rejected by every
  admission path;
- envelopes and genesis claims are built today by `nodus-cli v2-envelope`
  / `nodus-cli v2-claim` and by the web wallet's browser module, not by
  this library.

### Validator liveness (Rule N) — tokenomics-v3 P1

Real signature attendance, not proposer credit: every validator's
attendance is counted from cometbft's own `decided_last_commit` — only a
`BlockIDFlagCommit` vote counts (NIL and ABSENT do not). At every epoch
boundary, a bonded validator is checked against two conditions, BOTH
required, through ONE shared predicate
(`nodus_witness_v2_attendance_meets_bar`):

- **50% bar** — signed at least 50% of the epoch's blocks
  (`DNAC_LIVENESS_THRESHOLD_BPS`, 5000 bps; lowered from 80%/8000 on
  2026-09-23 — see below);
- **recency** — signed at least one block within the last 120 blocks
  (`DNAC_SETTLEMENT_ATTENDANCE_WINDOW_BLOCKS`).

**Only if it had a DUTY.** A validator is checked ONLY if it is
`ACTIVE` AND an entry of the committee snapshot that governed the epoch
just ending: at boundary `H`, Rule N selects the authority snapshot for
`H − DNAC_EPOCH_LENGTH` (`v2ep_rule_n`, `duty_epoch_start`). The older
two-epochs/one-epoch explanation is superseded by this explicit lookup.
Every other bonded validator
(RETIRING is never scanned; ACTIVE without a duty — e.g. staked
mid-epoch — or ELIGIBLE) has its miss counter RESET to 0 instead: an
epoch without a duty breaks the chain of consecutive misses, so a
brand-new validator is never charged a miss it had no way to avoid, and
a stale counter from an unrelated earlier epoch can never combine with a
later, unrelated miss to trigger a retirement.

A validator that fails either condition in **two consecutive DUTY
epochs** (`DNAC_AUTO_RETIRE_EPOCHS = 2`) is marked AUTO_RETIRED — with
no cut to principal by Rule N — **unless the validators that
would be seated in the NEXT epoch could no longer commit a block
without their single largest member**, in which case the boundary
retires NOBODY that round: counters keep their incremented values so the
retirement fires at the first boundary where the survivors can carry it,
and the active set does not shrink. The check runs on voting power, the
same unit cometbft is told, through `nodus_witness_vset_powers`: a
ruleset-1 snapshot uses `total_stake / DNAC_DECIMAL_UNIT`; a ruleset-2
snapshot uses counted (capped) power at that snapshot epoch
([HF-6 design §5](../docs/plans/2026-10-03-hf5-validator-owner-stake-design.md),
[K1/K2 decision](../docs/plans/decisions/2026-10-08-kurultay-14-hf6-summary.md)). Take
the set the boundary is about to freeze for the next epoch with the
retirements applied — only validators that set can actually seat, so a
fresh staker still inside its two-epoch tenure does not count — add up
its power `P`, find its largest member `max`, and allow the retirement
only if `(P − max) > P × 2 / 3` (cometbft's own integer commit
threshold). An empty next set is never allowed. Equal stakes need at
least 4 survivors (3 of 4 clears two-thirds, 2 of 3 does not); a 4-member
set where one member holds 40% fails. A floor was reinstated 2026-09-23
(reversing an earlier "no floor needed" call) once red-team review
showed the bar and the 120-block window can fail DIFFERENT validators in
the same boundary — a majority of a small committee can miss one or the
other even though the average attendance argument alone (below) says the
bar can't fail everyone by itself — and it was moved from a head count
("at least 4 bonded") to this voting-power rule the same day, because
the head count also counted stakers that could not yet be seated and
ignored how stake is spread. The September 23 discussion also recorded
questions about how many members
one boundary could retire and about a dominant member blocking retirement.
Its 100-member example was a historical illustration, not a currently
seatable successor committee (the current successor cap is 32), and those
questions are not current instructions to reopen the later adopted HF-6
counted-power decisions. No current live committee distribution is claimed.
Delegators' principal is never touched by Rule N regardless of their
validator's outcome.

**Keep signing until removal takes effect.** At boundary `H`, graduation
checks the authority snapshot for `H`: a RETIRING or AUTO_RETIRED row
still present there is deferred. Generation 4 and later match its
`validator_id`; earlier generations match its public key. The bond's
cooldown starts at the actual graduation boundary, not at the UNSTAKE
request. The boundary's validator updates are then applied by CometBFT at
`H + 2`, through its separate two-block update delay. Keep the node running
and signing until its consensus removal takes effect; an elapsed epoch
alone is not a confirmation of removal. The September 23 P1 record
introduced the graduation deferral after identifying the risk of operators
shutting down while their validators were still required to vote.

**The SAME predicate, at the SAME rate, decides epoch rewards — including
epoch 0.** The reward distribution's participation bar
(`nodus_witness_v2_econ.c`, tokenomics-v3 P2) calls
`nodus_witness_v2_attendance_meets_bar` too, instead of a formula of its
own. The attendance test is shared; payout eligibility and membership also
have their own conditions, including duty, status and the retirement floor
(operator decision, 2026-09-22 record §1: "tek kural, iki tüketici" —
one rule, two consumers).
Before this, the settlement bar carried an extra `× committee_count`
factor left over from the retired PROPOSER-credit era, which made its
EFFECTIVE rate ~11% while Rule N's was 80%. A genesis-epoch carve-out
that paid every epoch-0 validator regardless of real attendance was
removed the same round (2026-09-23): it was written for the old
proposer-credit counter, which really was zero at genesis for every
honest validator, but signature-based attendance credits from block 2
onward, so epoch 0 has real, checkable attendance like any other epoch.

**Why the historical change to 50% and the power floor.** A cometbft
block needs voting power `floor(2 × total_power / 3) + 1`, not a fixed
fraction of validator signatures by head count. Equal-weight seven-member
sets need five votes; equal-weight three-member sets need all three.
There is no universal ~70% per-validator attendance bound across committee
sizes or unequal voting weights.

The September 23 P1 record attributed the 80% → 50% change and restoration
of a retirement floor to its then-observed test behavior. It reported
`test_v2_econ.c`'s `t_settlement_offline` logging "Rule N: auto-retired
3 validator(s)", then "epoch 2160: committee is empty (count=0)", then a
block FAULT at the old 8000 bps value. That is retained historical test
evidence, not a result reproduced by this documentation audit or a proof
about every current committee configuration. The same record's worked
seven-validator example combined attendance and recency failures. Current
code keeps both conditions in the shared predicate and gates retirement
with the next snapshot's voting-power check described above; the historical
average-attendance explanation does not establish current liveness by itself.

Per-block attendance counts (`v2_attendance`, keyed by the validator's
32-byte cometbft address) live OUT OF the ledger's canonical validator
record — they are a bookkeeping table, not part of consensus state,
except through a once-per-epoch digest that does enter the state root.
The validator record itself (`dnac_validator_record_t`,
`dnac/include/dnac/validator.h`) carries: `pubkey`, `self_stake`,
`total_delegated`, `external_delegated`, `commission_bps`,
`pending_commission_bps`, `pending_effective_block`, `status`,
`active_since_block`, `unstake_commit_block`,
`unstake_destination_fp`/`_pubkey`, `last_validator_update_block`, and
`consecutive_missed_epochs` (the ONLY Rule N state this record still
carries — incremented on a missed epoch, reset to 0 on a clean one). The
two older per-block counters this record used to carry
(`last_signed_block`, `signed_blocks_this_epoch`) are RETIRED.

## Security

- **Dilithium5 everywhere** — TX signers, witness attestations, BFT votes
- **Nullifiers** (SHA3-512) — double-spend prevention for transparent
  UTXOs. Owners, amounts and output seeds are exposed in the transfer
  encoding; these nullifiers do not hide UTXO linkage.
- **Fail-closed verification** — DB errors are treated as "nullifier
  exists"; a witness that cannot compute its state does not vote
- **Chain-ID binding** — all BFT messages are validated against the
  chain ID to prevent cross-chain replay
- **Supply invariant** — native supply is hard-conserved by the witness
  supply gate: genesis − burned == coins + bonds + delegations + reward
  pool + unpaid rewards + unclaimed genesis allocations + shielded pool
  balances (tokenomics-v3 P2; nothing is minted); explicit burns and the pool
  are tracked in committed supply state

## Status

**Testnet** — Nodus Chain has been a public testnet since 30 September
2026, on seven validator nodes, started from a fresh genesis. It is not
wiped any more: a change to the chain's rules is a hard fork that takes
effect at an agreed block height (`nodus/docs/DEPLOY_RUNBOOK.md` §2.2).
Query the chain id from the network rather than hardcoding it.

## License

Licensed under the [Apache License 2.0](LICENSE) (aligned with the rest
of the monorepo since 2026-04-24).

## Related

- [Nodus](../nodus/README.md) — `nodus-server`: DHT + embedded Nodus Chain validator
- [Web Wallet](../web-wallet/README.md) — browser wallet that sends and stakes NODUS on the testnet
- [DNA Connect](../messenger/README.md) — the frozen messenger + wallet built on this library
- [Explorer](../explorer/README.md) — Scan, the read-only chain indexer
