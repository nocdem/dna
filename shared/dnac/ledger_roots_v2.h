/**
 * @file shared/dnac/ledger_roots_v2.h
 * @brief Ledger V2 Season 2 — the tagged state-root hierarchy (INACTIVE).
 *
 * Canonical hashing for the V2 hierarchy: SYSTEM/CORE composition, the
 * generic DomainHead + domains_root Merkle, global_state_root, supply_root
 * and token_root.
 *
 * ACTIVATION: this hierarchy IS the version-3 (cometbft) chain's state
 * root — global_state_root is the app_hash every block commits
 * (nodus_witness_cmt_app.c `resp->app_hash = blk->out_global_root`), and
 * the SYSTEM / CORE runtimes' state roots are nodus_witness_system_root_v2
 * / nodus_witness_core_root_v2 (nodus_witness_v2_claims.c). The legacy
 * five-input state_root (nodus_witness_merkle.c combine_v3) and the
 * `epoch_state` leg are DELETED by the tokenomics-v3 root-layout round
 * (docs/plans/decisions/2026-09-25-root-layout-round.md K2/K3).
 *
 * Conventions (architecture report §5.1, S2 charter §1):
 *   - SHA3-512 everywhere (qgp_sha3_512 — same digest in both trees);
 *   - every preimage starts with a FIXED 16-byte zero-padded ASCII tag;
 *   - fixed-width unsigned integers, big-endian;
 *   - no native struct serialization;
 *   - iterated collections sorted by their canonical key, duplicates reject;
 *   - EMPTY subtrees are TAGGED roots (SHA3-512 of the tag alone), never
 *     all-zero placeholders;
 *   - any missing/unreadable component fails the whole computation (-1) —
 *     no partial or fallback root is ever produced.
 *
 * ── TAG TABLE (each exactly 16 bytes, zero-padded) ────────────────────
 *   composition   "NDS.SYS.v4"      system_state_root (final pre-testnet
 *                                   wipe, package W-A: the treasury_root
 *                                   leg APPENDED as the 8th leg — a
 *                                   changed preimage is never hashed
 *                                   under the old tag; "NDS.SYS.v3" is
 *                                   HISTORY, the 7-leg composition of
 *                                   the root-layout round, "NDS.SYS.v2"
 *                                   the 8-leg composition of P1 (with
 *                                   epoch_state, no treasury) and
 *                                   "NDS.SYS.v1" the 7-leg one before
 *                                   it)
 *                 "NDS.CORE.v2"     core_state_root (tokenomics-v3 P2
 *                                   added the accrual_root leg — a
 *                                   changed preimage is never hashed
 *                                   under the old tag; "NDS.CORE.v1" is
 *                                   HISTORY, the 6-leg composition
 *                                   before P2)
 *                 "NDS.GLOBAL.v1"   global_state_root
 *   supply        "NDS.SUPPLY.v2"   supply_root (leafless single hash;
 *                                   P2 added reward_pool — "NDS.SUPPLY.v1"
 *                                   is HISTORY, the 3-counter preimage)
 *   accrual (P2)  "NDS.ACLEAF.v1"   reward-accrual leaf
 *                 "NDS.ACNODE.v1"   reward-accrual Merkle inner node
 *   tokens        "NDS.TOKLEAF.v1"  token leaf
 *                 "NDS.TOKNODE.v1"  token Merkle inner node
 *   treasury      "NDS.TRLEAF.v1"   treasury-pool leaf (W-A)
 *   (W-A)         "NDS.TRNODE.v1"   treasury-pool Merkle inner node
 *   genesis       "NDS.SYSPAYL.v3"  system_payload_root (W-A: 5 legs,
 *   payload                         treasury_root APPENDED last;
 *                                   "NDS.SYSPAYL.v2" is HISTORY, the
 *                                   4-leg form of the root-layout round,
 *                                   "NDS.SYSPAYL.v1" the 5-leg form with
 *                                   epoch_state before it)
 *   RETIRED       "NDS.EPOCH.v2" / "NDS.EPNODE.v2" / "NDS.E.EPOCH.v2" —
 *                 the epoch_state leg's leaf / inner node / empty root,
 *                 DELETED with the leg (root-layout round K2). Never
 *                 reused for another preimage.
 *   domains      "NDS.DOMHEAD.v1"  DomainHead hash
 *                 "NDS.DOMNODE.v1"  domains Merkle inner node
 *   vset (S3)     "NDS.VSLEAF.v1"   validator-set snapshot leaf
 *                 "NDS.VSNODE.v1"   validator-set Merkle inner node
 *   attendance    "NDS.ATTEP.v1"    per-epoch attendance digest (P1, S-2)
 *   (P1, S-2)     "NDS.ATLEAF.v1"   attendance leg leaf
 *                 "NDS.ATNODE.v1"   attendance leg Merkle inner node
 *   empty roots   "NDS.E.VSET.v1"   validator_set_root   (EMPTY vset table)
 *                 "NDS.E.DOMREG.v1" domain_registry_root (until S4)
 *                 "NDS.E.MANIF.v1"  manifest_root        (until S6)
 *                 "NDS.E.POOLS.v1"  pools_root           (until S7)
 *                 "NDS.E.CLAIMS.v1" claims_root          (until S6)
 *                 "NDS.E.NAMES.v1"  name_root            (timing open, O-7)
 *                 "NDS.E.TOKENS.v1" token_root of an EMPTY registry
 *                 "NDS.E.ATTND.v1" attendance_root of an EMPTY
 *                                   v2_attendance_epoch table (P1)
 *                 "NDS.E.ACCRU.v1"  accrual_root of an EMPTY
 *                                   v2_reward_accrual table (P2)
 *                 "NDS.E.TREAS.v1"  treasury_root of an EMPTY
 *                                   v2_treasury table (W-A)
 *   Collision scan (W-A): `git grep -n "NDS\.TR\|NDS\.E\.TREAS\|TRLEAF\|
 *   TRNODE"` over the whole tree found NO prior use of the three W-A
 *   tags before adoption. SELF-CONSISTENT, not externally referenced —
 *   the P1 ATTEP / P2 ACLEAF precedent; the proof is an INDEPENDENT
 *   oracle KAT over this contract (author != auditor).
 *   storage       "NDS.SYS.v5"      system_state_root v5 (9 legs, the
 *   (storage      "NDS.STOR.v2"     storage_root APPENDED last) and the
 *    reward v1)                     storage leg composition (4 legs —
 *                                   archive reward; "NDS.STOR.v1", the
 *                                   3-leg form, was replaced before any
 *                                   activation and is retired, never
 *                                   reused)
 *                 "NDS.STLEAF.v2"   storage registry leaf (fail_streak
 *                                   and, K9, grace_until appended;
 *                                   "NDS.STLEAF.v1" retired the same
 *                                   way)
 *                 "NDS.STRNODE.v1"  storage registry Merkle inner node
 *                 "NDS.STSET.v1"    frozen storage set hash S(H)
 *                 "NDS.STSLEAF.v1"  frozen-sets leaf
 *                 "NDS.STSNODE.v1"  frozen-sets Merkle inner node
 *                 "NDS.STREP.v1"    storage report leaf
 *                 "NDS.STRPNODE.v1" storage report Merkle inner node
 *                 "NDS.STEXIT.v1"   storage exit release UTXO identity
 *                 "NDS.E.STREG.v1"  registry_root of an EMPTY registry
 *                 "NDS.E.STSET.v1"  sets_root with NO frozen set
 *                 "NDS.E.STREP.v1"  reports_root with NO report
 *   Storage tags: decision 2026-10-04-storage-reward-approved.md (bytes
 *   doc docs/plans/2026-10-04-storage-reward-bytes.md items 1-6).
 *   Collision scan 2026-10-04: `git grep -F` of each tag over the whole
 *   tree and every branch — no prior use. SELF-CONSISTENT, not
 *   externally referenced; proven by an INDEPENDENT oracle KAT before
 *   merge (author != auditor). "NDS.STPROBE.v1" (bytes item 7) is an
 *   OFF-CHAIN probe seed and is NOT defined here.
 *   archive       "NDS.STSEG.v1"    segment root Root(k) (a PLAIN hash
 *   (storage                        over 17,280 header hashes)
 *    reward v1    "NDS.STSGLEAF.v1" segment list leaf
 *    rev 4)       "NDS.STSGNODE.v1" segment list Merkle inner node
 *                 "NDS.E.STSEG.v1"  segments_root with NO segment
 *                 "NDS.STASGN.v1"   assignment key A(k)
 *                 "NDS.STSAMP.v1"   OFF-CHAIN probe sample x_i (never a
 *                                   consensus input; here so the probe
 *                                   client and the KAT share ONE
 *                                   implementation)
 *   Archive tags: decision 2026-10-05-archive-reward-bytes-approved.md
 *   (bytes doc docs/plans/2026-10-05-archive-reward-bytes.md items 1-5,
 *   §6). Collision scan 2026-10-05: `git grep -E` of each new tag over
 *   the tree (oracle vectors excluded) — no prior use. SELF-CONSISTENT,
 *   not externally referenced; the independent oracle
 *   nodus/tests/vectors/archive_reward_oracle.py is the KAT.
 *   "NDS.STPROBE.v2" (the off-chain probe REQUEST, bytes §6) is a wire
 *   of the probe client and is NOT defined here.
 *   HF-7 roots    "NDS.BCLEAF.v1"   balance-copy leaf (S1)
 *   (snapshot     "NDS.BCNODE.v1"   balance-copy Merkle inner node
 *    design §8.9, "NDS.E.BCOPY.v1"  bcopy_root of an EMPTY v2_balance_copy
 *    APPROVED     "NDS.VSTAT.v1"    active-count leg (S2; no empty tag)
 *    2026-10-15;  "NDS.SMLEAF.v1"   storage-member leaf (S3)
 *    P1a: pure,   "NDS.SMNODE.v1"   storage-member Merkle inner node
 *    no caller)   "NDS.E.STMEM.v1"  stmem_root of an EMPTY members table
 *                 "NDS.SYS.v6"      system_state_root v6 (S4, 12 legs)
 *                 "NDS.STSGLEAF.v2" segment leaf v2 (S5, + published_height)
 *                 "NDS.DOMHEAD.v2"  DomainHead v2 hash (S6, + last_upd_hash)
 *                 "NDS.RPLEAF.v1"   replay leaf (S7)
 *                 "NDS.RPNODE.v1"   replay Merkle inner node
 *                 "NDS.E.REPLAY.v1" replay_root of an EMPTY relation
 *                 "NDS.GLOBAL.v2"   global_state_root v2 (S8)
 *   HF-7 collision scan 2026-10-20: `git grep -nF` of each of the 14 tags
 *   over the tree at 47b5d67ef — found ONLY in the oracle and its KAT
 *   (nodus/tests/vectors/hf7_root_coverage_oracle.py / _kat.json).
 *   SELF-CONSISTENT, not externally referenced; the independent oracle
 *   KAT is the proof (author != auditor). The S5 inner node / empty tag,
 *   the S6 inner node and the existing v5 / v1 tags are reused unchanged.
 *   (domains_root has NO empty tag: SYSTEM must always be present — an
 *    empty domain list is a hard error, not an empty tree.)
 *   HF-9 trie   "NDS.CORE.v4"     core_state_root v4 (plan §6, D23: same 7
 *   generation  "NDS.SYS.v7"      legs in the same order as "NDS.CORE.v2";
 *   (plan docs/ "NDS.STOR.v3"     utxo / token / claims / name are the
 *   plans/                        trie roots L1-L4) / system_state_root v7
 *   approved/                     (same 12 legs as "NDS.SYS.v6"; vset =
 *   2026-11-04-                   L7, attendance = L8) / storage_root v3
 *   hf9.md §6,                    (same 4 legs as "NDS.STOR.v2"; registry
 *   AD-4)                         = L5, segments = L6)
 *                 "NDS.STHRW.v1"  rendezvous score tag (plan §8.3, AD-5;
 *                                 defined by HF-9 package WP4 in this
 *                                 file: dna_v2_segment_score; the scan
 *                                 below covers it)
 *   Every tag is exactly 16 bytes, zero-padded ASCII. "NDS.CORE.v3" is
 *   NOT used: it is defined differently (8 legs with dist_root) in
 *   docs/plans/2026-09-11-nodus-ledger-snapshot-design.md:137, was never
 *   implemented and stays unused (operator "2 için Astra'nın cevabı ile
 *   ilerleyelim.", docs/plans/decisions/2026-11-04-hf9-scope.md).
 *   HF-9 collision scan (plan §6, Kurultay 55 A4 / F-8), two runs:
 *     (1) main, 2026-11-04, tracked tree at 57942442e, `git grep -nF`:
 *         0 lines for each of the four tags; local `grep -rnF` over
 *         docs/plans: NDS.CORE.v4 26 lines, NDS.STOR.v3 15, NDS.SYS.v7
 *         15, NDS.STHRW.v1 14, all in HF-9 records (docs/plans/
 *         2026-11-04-hf9-tag-scan.md); C string literals starting with a
 *         tag in shared/dnac and nodus/src: 0 each.
 *     (2) HF-9 WP3, re-run on its base 005f3509c (`git grep -nF <tag>
 *         HEAD`): NDS.CORE.v4 6 lines, NDS.STOR.v3 4, NDS.SYS.v7 6,
 *         NDS.STHRW.v1 4 — every line in nodus/tests/vectors/hf9_kat.json
 *         or nodus/tests/vectors/hf9_kat_oracle.py (the independent T-4
 *         oracle and its vectors), none in C code; docs/plans `grep -rnF`:
 *         27 / 16 / 16 / 15 lines, HF-9 records only.
 *   Independent oracle: nodus/tests/vectors/hf9_kat_oracle.py (author !=
 *   the C author; cross-check: the new tags are absent from the 73 tag
 *   strings of ledger_roots_v2.c and manifest_wire.c) — the KAT groups
 *   "new_tags" and "compositions" of hf9_kat.json, compared by
 *   nodus/tests/test_hf9_kat.c. SELF-CONSISTENT, not externally
 *   referenced (the compositions are this project's, like every tag
 *   above). Precedent: the HF-7 block above.
 *
 * ── Composition preimages (exact) ─────────────────────────────────────
 *   system_state_root = SHA3-512("NDS.SYS.v4"  ‖ validator_root[64]
 *       ‖ delegation_root[64] ‖ chain_config_root[64]
 *       ‖ validator_set_root[64] ‖ domain_registry_root[64]
 *       ‖ manifest_root[64] ‖ attendance_root[64]
 *       ‖ treasury_root[64])                            — 8 legs
 *     tokenomics-v3 P1 (D-4, S-2) added the attendance leg ("NDS.SYS.v1"
 *     -> "NDS.SYS.v2"); the root-layout round (K2, 2026-09-25) removed
 *     the epoch_state leg — its table had no writer left after P2 — and
 *     moved the tag again ("NDS.SYS.v2" -> "NDS.SYS.v3"); the final
 *     pre-testnet wipe (package W-A, 2026-09-28/29, decision
 *     2026-09-28-treasury-pools-and-exact-self-stake.md answers 9 + 12)
 *     APPENDS treasury_root as the 8th and LAST leg ("NDS.SYS.v3" ->
 *     "NDS.SYS.v4"): a changed composition is a new tag, never the same
 *     tag over different bytes. `system_payload_root` below moved with
 *     it ("NDS.SYSPAYL.v3", 5 legs) — the treasury is SEEDED at genesis,
 *     so unlike attendance/domreg/manifest it IS a payload leg.
 *   treasury leaf (W-A) = SHA3-512("NDS.TRLEAF.v1" ‖ pool_id(4 BE)
 *       ‖ balance(8 BE))  — one per `v2_treasury` row; 16 + 4 + 8 = 28
 *       preimage bytes.
 *   treasury_root (W-A) = tagged Merkle over the treasury leaves,
 *       STRICTLY ascending pool_id (duplicates reject), inner
 *       "NDS.TRNODE.v1", n == 0 -> DNA_V2_EMPTY_TREASURY
 *       (SHA3-512("NDS.E.TREAS.v1" zero-padded to 16 bytes)). The pools
 *       are keyless and locked (pool ids 1..9 in the tokenomics §1 table
 *       order: 1 Storage, 2 Compute, 3 VPN/Bandwidth, 4 Future services,
 *       5 Security/bug bounty, 6 Liquidity, 7 Ecosystem grants,
 *       8 Foundation, 9 Community airdrop); this function commits
 *       whatever rows it is given and does not itself bound pool_id.
 *   core_state_root   = SHA3-512("NDS.CORE.v2" ‖ utxo_root[64]
 *       ‖ token_root[64] ‖ pools_root[64] ‖ claims_root[64]
 *       ‖ name_root[64] ‖ supply_root[64] ‖ accrual_root[64])
 *     tokenomics-v3 P2 (design §7 P2-8): the 7th leg `accrual_root`
 *     (the per-recipient reward accrual, v2_reward_accrual) and a NEW
 *     composition tag ("NDS.CORE.v1" -> "NDS.CORE.v2").
 *   global_state_root = SHA3-512("NDS.GLOBAL.v1" ‖ domains_root[64])
 *   supply_root       = SHA3-512("NDS.SUPPLY.v2" ‖ genesis_supply_raw(8 BE)
 *       ‖ total_minted_raw(8 BE) ‖ total_burned_raw(8 BE)
 *       ‖ reward_pool_raw(8 BE))
 *     tokenomics-v3 P2 (design §7 P2-8, "supply yaprağı reward_pool
 *     alanını içerir"): the reward pool is a committed counter of the
 *     native asset exactly like the three before it, so it joins THIS
 *     leaf rather than a leg of its own; the tag moves to "v2" because
 *     the preimage changed.
 *   accrual leaf (P2) = SHA3-512("NDS.ACLEAF.v1" ‖ owner_fp[64]
 *       ‖ amount(8 BE))   — one per `v2_reward_accrual` row, owner_fp
 *       = the recipient's raw 64-byte SHA3-512(pubkey).
 *   accrual_root (P2) = tagged Merkle over the accrual leaves, STRICTLY
 *       ascending owner_fp (duplicates reject), inner "NDS.ACNODE.v1",
 *       n == 0 -> DNA_V2_EMPTY_ACCRUAL.
 *
 *   SUPPLY OWNERSHIP (genericity correction, locked): the native DNAC
 *   issuance counters (genesis/minted/burned) are the NATIVE ASSET's
 *   commitment and the native asset belongs to the DNA_CORE runtime —
 *   supply_root is therefore a leg of core_state_root, NOT of
 *   system_state_root. This is a property of the CORE runtime's OWN
 *   root composition, not a framework rule: no generic structure
 *   assumes every domain has a supply leg; a future runtime commits
 *   its own asset state however its state root defines it.
 *   DomainHead hash   = SHA3-512("NDS.DOMHEAD.v1" ‖ domain_id(4 BE)
 *       ‖ domain_state_root[64] ‖ domain_height(8 BE)
 *       ‖ last_updated_global_height(8 BE) ‖ ruleset_version(4 BE)
 *       ‖ status(1))                                  — 105-byte payload
 *   token leaf hash   = SHA3-512("NDS.TOKLEAF.v1" ‖ token_id[64]
 *       ‖ decimals(1) ‖ flags(1) ‖ supply(8 BE) ‖ block_height(8 BE)
 *       ‖ name_len(2 BE) ‖ name ‖ symbol_len(2 BE) ‖ symbol
 *       ‖ creator_len(2 BE) ‖ creator_fp)
 *     (tokens.timestamp is EXCLUDED: it is bound from the LOCAL wall clock
 *      at apply time (nodus_witness_db.c token_add time(NULL)) and is
 *      therefore node-divergent — hashing it would fork the root.)
 *   vset leaf (S3)    = SHA3-512("NDS.VSLEAF.v1" ‖ epoch(8 BE)
 *       ‖ snapshot_hash[64])       — `epoch` is the EPOCH START HEIGHT and
 *       `snapshot_hash` is dna_vset_hash of the canonical snapshot bytes
 *       (shared/dnac/vset_wire.h). The snapshot BODY is never re-hashed
 *       here: the leaf binds the already-tagged snapshot commitment.
 *   attendance digest (P1, S-2) = SHA3-512("NDS.ATTEP.v1" ‖
 *       epoch_start(8 BE) ‖ n(4 BE) ‖
 *       Σ_{rows ASC by voter_id} (voter_id[32] ‖ signed_count(8 BE) ‖
 *                                 last_signed_height(8 BE)))
 *     `epoch_start` is the epoch that JUST ENDED at the boundary writing
 *     this digest (H - E); the sum ranges over EVERY row of the
 *     out-of-root `v2_attendance` table (no status join — any divergence
 *     anywhere in that table is caught, not just among seated
 *     validators). Rows MUST be strictly ascending by voter_id
 *     (duplicates reject). This is a PLAIN hash, not a Merkle tree — one
 *     digest per epoch, stored in `v2_attendance_epoch.digest`.
 *   attendance leaf (P1, S-2)   = SHA3-512("NDS.ATLEAF.v1" ‖
 *       epoch_start(8 BE) ‖ digest[64])   — the leaf of `attendance_root`
 *     below, one per row of `v2_attendance_epoch`.
 *
 *   ── storage reward v1 (bytes doc items 1-6; every tag 16 B padded) ──
 *   system_state_root v5 = SHA3-512("NDS.SYS.v5" ‖ validator_root[64]
 *       ‖ delegation_root[64] ‖ chain_config_root[64]
 *       ‖ validator_set_root[64] ‖ domain_registry_root[64]
 *       ‖ manifest_root[64] ‖ attendance_root[64]
 *       ‖ treasury_root[64] ‖ storage_root[64])          — 9 legs
 *     the 8 v4 legs in v4 order, storage_root APPENDED last (the W-A
 *     precedent). Used from the storage activation height on; before it
 *     "NDS.SYS.v4" above, unchanged. "NDS.SYSPAYL.v3" is unchanged —
 *     storage is not seeded at genesis.
 *   storage_root = SHA3-512("NDS.STOR.v2" ‖ registry_root[64]
 *       ‖ sets_root[64] ‖ reports_root[64] ‖ segments_root[64])
 *       (archive bytes item 5 — replaces the 3-leg "NDS.STOR.v1")
 *   registry leaf = SHA3-512("NDS.STLEAF.v2" ‖ node_fp[64] ‖ payee_fp[64]
 *       ‖ bond(8 BE) ‖ status(1) ‖ registered_height(8 BE)
 *       ‖ exit_height(8 BE) ‖ fail_streak(4 BE) ‖ grace_until(8 BE))
 *       — status 1 ACTIVE, 2 EXITING, 3 RELEASED (0 and > 3 invalid:
 *       refused, never hashed); 16 + 165 = 181 B (archive bytes item 4;
 *       grace_until appended by K9 before any activation, the tag
 *       stays "NDS.STLEAF.v2"). payee_fp = the OWNER since HF-6 (design
 *       docs/plans/2026-10-03-hf5-validator-owner-stake-design.md rev 6
 *       §11.2: the STORAGE_REGISTER call's owner_fp; the reward and the
 *       exit release go to it) — a meaning change only, the bytes and the
 *       field name are unchanged.
 *   ── archive reward (bytes doc 2026-10-05 items 1-3, §6) ──
 *   Root(k) = SHA3-512("NDS.STSEG.v1" ‖ k(8 BE) ‖ count(4 BE) = 17280
 *       ‖ hash[(k−1)·17280 + 1] ‖ … ‖ hash[k·17280])  — hash[h] the
 *       64-byte v2_blocks.block_id at height h, ascending; k >= 1 and
 *       k·17280 <= UINT64_MAX. A PLAIN hash (1,105,948-byte preimage).
 *   segment leaf = SHA3-512("NDS.STSGLEAF.v1" ‖ k(8 BE) ‖ Root(k)[64])
 *   segments_root = tagged Merkle over the segment leaves, STRICTLY
 *       ascending k, inner "NDS.STSGNODE.v1", n == 0 ->
 *       DNA_V2_EMPTY_STORAGE_SEGS ("NDS.E.STSEG.v1").
 *   A(k) = SHA3-512("NDS.STASGN.v1" ‖ Root(k)[64])
 *   holders(k) = the DNA_V2_STORAGE_HOLDERS (3) members with
 *       fail_streak < DNA_V2_STORAGE_FAIL_LIMIT (3) of smallest
 *       A(k) XOR node_fp read as a 64-byte big-endian integer (memcmp
 *       order); fewer eligible -> all eligible; duplicates refused.
 *   x_i = SHA3-512("NDS.STSAMP.v1" ‖ nonce[32] ‖ target_fp[64] ‖ i(4 BE))
 *       (OFF-CHAIN); block index = BE u64 x_i[0..8) mod B, part index =
 *       BE u32 x_i[8..12) mod parts_total; B == 0 / parts_total == 0
 *       refused.
 *   registry_root = tagged Merkle over the registry leaves, STRICTLY
 *       ascending node_fp (duplicates reject), inner "NDS.STRNODE.v1",
 *       n == 0 -> DNA_V2_EMPTY_STORAGE_REG ("NDS.E.STREG.v1").
 *   S(H) = SHA3-512("NDS.STSET.v1" ‖ epoch_start H(8 BE) ‖ count(4 BE)
 *       ‖ node_fp[0] ‖ … ‖ node_fp[count−1])   — node_fp STRICTLY
 *       ascending (duplicates reject); count 0 allowed (hashes over the
 *       empty list, no special case); count > DNA_V2_STORAGE_SET_MAX
 *       refused. A PLAIN hash, not a Merkle tree.
 *   sets leaf = SHA3-512("NDS.STSLEAF.v1" ‖ H(8 BE) ‖ S(H)[64])
 *   sets_root = tagged Merkle over the sets leaves, STRICTLY ascending H,
 *       inner "NDS.STSNODE.v1", n == 0 -> DNA_V2_EMPTY_STORAGE_SETS
 *       ("NDS.E.STSET.v1").
 *   report leaf = SHA3-512("NDS.STREP.v1" ‖ epoch_start(8 BE) ‖ seat(4 BE)
 *       ‖ S(H)[64] ‖ bitmap_len(2 BE) ‖ bitmap[bitmap_len])  — bitmap_len
 *       == ceil(count/8) is the CALLER's check; this layer only refuses
 *       bitmap_len > DNA_V2_STORAGE_BITMAP_MAX (32).
 *   reports_root = tagged Merkle over the report leaves, STRICTLY
 *       ascending (epoch_start, seat) (equal pair rejects), inner
 *       "NDS.STRPNODE.v1", n == 0 -> DNA_V2_EMPTY_STORAGE_REPORTS
 *       ("NDS.E.STREP.v1").
 *   exit_id = SHA3-512("NDS.STEXIT.v1" ‖ chain_id[32]
 *       ‖ DNA_DOMAIN_CORE(4 BE) ‖ release_height(8 BE) ‖ node_fp[64])
 *   exit nullifier = SHA3-512(exit_id[64] ‖ 0x11 ‖ u32be(201))  — the
 *       EPGRAD shape (nodus_witness_v2_epoch.c) with its own kind byte
 *       DNA_V2_STORAGE_EXIT_KIND and output index
 *       DNA_V2_STORAGE_EXIT_OUT_IDX. node_fp = SHA3-512(node_pk), taken
 *       AS GIVEN (no 0x02 tree-tag prefix, unlike EPGRAD's pubkey_hash).
 *
 * ── Merkle construction (RFC6962-style, per tree) ─────────────────────
 *   leaves  = the already-tagged 64-byte hashes (DomainHead / token leaf /
 *             vset / attendance / accrual / treasury leaf), in strictly
 *             ascending
 *             canonical-key order;
 *   inner   = SHA3-512(NODE_TAG[16] ‖ left[64] ‖ right[64]);
 *   an unpaired (odd) node is PROMOTED to the next level unchanged —
 *   the final leaf is NEVER duplicated;
 *   n == 1  → root = the single leaf hash;
 *   n == 0  → the tree's tagged EMPTY root (tokens/vset/...) or an error
 *             (domains — SYSTEM mandatory).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_LEDGER_ROOTS_V2_H
#define SHARED_DNAC_LEDGER_ROOTS_V2_H

#include <stdint.h>
#include <stddef.h>

#include "ledger_ids.h"
#include "dnac/dnac.h"   /* DNAC_EPOCH_LENGTH (DNA_V2_SEGMENT_BLOCKS)  */

#ifdef __cplusplus
extern "C" {
#endif

#define DNA_V2_ROOT_LEN 64

/* ── Tagged empty roots ─────────────────────────────────────────────── */
typedef enum {
    DNA_V2_EMPTY_VSET = 0,     /* validator_set_root   (S3)  */
    DNA_V2_EMPTY_DOMREG,       /* domain_registry_root (S4)  */
    DNA_V2_EMPTY_MANIFEST,     /* manifest_root        (S6)  */
    DNA_V2_EMPTY_POOLS,        /* pools_root           (S7)  */
    DNA_V2_EMPTY_CLAIMS,       /* claims_root          (S6)  */
    DNA_V2_EMPTY_NAMES,        /* name_root            (O-7) */
    DNA_V2_EMPTY_TOKENS,       /* empty token registry       */
    /* root-layout round (K2): DNA_V2_EMPTY_EPOCH_V2 ("NDS.E.EPOCH.v2")
     * DELETED with the epoch_state leg. The enum is an index into the
     * tag table only — no value of it is hashed or sent — so the members
     * below shifting down one changes no byte of any root. */
    /* tokenomics-v3 P1 (D-4, S-2) — APPENDED. */
    DNA_V2_EMPTY_ATTENDANCE,   /* empty v2_attendance_epoch  */
    /* tokenomics-v3 P2 (P2-8) — APPENDED. */
    DNA_V2_EMPTY_ACCRUAL,      /* empty v2_reward_accrual    */
    /* final pre-testnet wipe, W-A — APPENDED. */
    DNA_V2_EMPTY_TREASURY,     /* empty v2_treasury          */
    /* storage reward v1 (bytes doc items 1-3) — APPENDED. */
    DNA_V2_EMPTY_STORAGE_REG,     /* "NDS.E.STREG.v1" registry   */
    DNA_V2_EMPTY_STORAGE_SETS,    /* "NDS.E.STSET.v1" frozen sets */
    DNA_V2_EMPTY_STORAGE_REPORTS, /* "NDS.E.STREP.v1" reports    */
    /* archive reward (2026-10-05 bytes item 2) — APPENDED. */
    DNA_V2_EMPTY_STORAGE_SEGS,    /* "NDS.E.STSEG.v1" segments   */
    /* HF-7 roots (snapshot design §8.9 S1/S3/S7, APPROVED 2026-10-15) —
     * APPENDED; the members above keep their index. */
    DNA_V2_EMPTY_BCOPY,           /* "NDS.E.BCOPY.v1" balance copy  */
    DNA_V2_EMPTY_STMEM,           /* "NDS.E.STMEM.v1" storage members */
    DNA_V2_EMPTY_REPLAY,          /* "NDS.E.REPLAY.v1" replay relation */
    DNA_V2_EMPTY__COUNT
} dna_v2_empty_kind_t;

/** SHA3-512 of the kind's 16-byte tag alone. @return 0 / -1. */
int dna_v2_empty_root(dna_v2_empty_kind_t kind, uint8_t out[DNA_V2_ROOT_LEN]);

/* ── supply_root ────────────────────────────────────────────────────── */
/** tokenomics-v3 P2: gained `reward_pool_raw` and the tag "NDS.SUPPLY.v2"
 *  (was "NDS.SUPPLY.v1" over the three counters). */
int dna_v2_supply_root(uint64_t genesis_supply_raw,
                       uint64_t total_minted_raw,
                       uint64_t total_burned_raw,
                       uint64_t reward_pool_raw,
                       uint8_t out[DNA_V2_ROOT_LEN]);

/** Nodus EVM (design docs/plans/2026-10-04-nodus-evm-chain-integration-design.md
 *  rev 3 §5): the supply leaf of the EVM generation's CORE runtime —
 *    SHA3-512( DNA_V2_SUPPLY_TAG_EVM (16 bytes, zero-padded)
 *              ‖ genesis ‖ minted ‖ burned ‖ reward_pool
 *              ‖ evm_reserve_raw )                 (u64 BE each)
 *  The leaf GAINS the CORE EVM reserve bucket, so it is hashed under a NEW
 *  tag (a changed preimage is never hashed under the old one). Selected
 *  ONLY by a CORE runtime of generation >= the EVM generation
 *  (nodus_rt_core_state_root): every older generation keeps
 *  dna_v2_supply_root, byte-identical. The tag string is ONE definition
 *  (renumber at merge with another root change) — PROPOSED here, by the
 *  NDS.SUPPLY.vN precedent; collision scan: no other "NDS.SUPPLY.v3" in
 *  the tree. Operator approval of the tag is pending (the decision
 *  2026-10-02-onchain-names.md item 18 precedent). @return 0 / -1. */
#define DNA_V2_SUPPLY_TAG_EVM "NDS.SUPPLY.v3"
int dna_v2_supply_root_evm(uint64_t genesis_supply_raw,
                           uint64_t total_minted_raw,
                           uint64_t total_burned_raw,
                           uint64_t reward_pool_raw,
                           uint64_t evm_reserve_raw,
                           uint8_t out[DNA_V2_ROOT_LEN]);

/* ── accrual_root (tokenomics-v3 P2, P2-8) ─────────────────────────────
 * The per-recipient reward accrual (`v2_reward_accrual`): what each
 * owner has earned at past epoch boundaries and not yet been paid. A leg
 * of core_state_root. */

/** leaf = SHA3-512("NDS.ACLEAF.v1" ‖ owner_fp[64] ‖ amount(8 BE)).
 *  @return 0 / -1. */
int dna_v2_accrual_leaf_hash(const uint8_t owner_fp[DNA_V2_ROOT_LEN],
                             uint64_t amount,
                             uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * accrual_root over `v2_reward_accrual` rows, STRICTLY ASCENDING owner_fp
 * (byte-lexicographic; equal or descending neighbours reject — insertion
 * order can never reach the root); inner = SHA3-512("NDS.ACNODE.v1" ‖
 * left ‖ right); odd node promoted; n == 1 the single leaf; n == 0 ->
 * DNA_V2_EMPTY_ACCRUAL.
 * @return 0 / -1 (NULL, bad order, allocation or digest failure).
 */
int dna_v2_accrual_root(const uint8_t (*owner_fps)[DNA_V2_ROOT_LEN],
                        const uint64_t *amounts, size_t n,
                        uint8_t out[DNA_V2_ROOT_LEN]);

/* ── name_root (HF-4) ──────────────────────────────────────────────────
 * The on-chain names (`v2_names`, design docs/plans/2026-10-02-onchain-
 * names-design.md rev 4 §2 "name_root"; tags approved by decision
 * 2026-10-02-onchain-names.md item 18). The EXISTING 5th leg of
 * core_state_root (it was the tagged-empty placeholder since S2), so the
 * composition tag "NDS.CORE.v2" does not change: an empty table is
 * byte-identical to every pre-H root. */

/** Longest name the leaf accepts (DNAC_NAME_MAX_LEN, dnac.h). */
#define DNA_V2_NAME_MAX_LEN 36u

typedef struct {
    uint8_t  name_len;                      /* 1..DNA_V2_NAME_MAX_LEN     */
    uint8_t  name[DNA_V2_NAME_MAX_LEN];
    uint8_t  owner[DNA_V2_ROOT_LEN];        /* 64 raw bytes               */
    uint64_t registered_height;
} dna_v2_name_row_t;

/** leaf = SHA3-512("NDS.NMLEAF.v1" ‖ name_len u8 ‖ name ‖ owner[64]
 *  ‖ registered_height u64 BE). @return 0 / -1 (NULL, length 0 or over
 *  DNA_V2_NAME_MAX_LEN). */
int dna_v2_name_leaf_hash(const dna_v2_name_row_t *row,
                          uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * name_root over `v2_names` rows in STRICTLY ascending BINARY name order
 * (memcmp over the common prefix, then the shorter first — "abc" < "abcd"
 * < "abd"; equal or descending neighbours reject); inner =
 * SHA3-512("NDS.NMNODE.v1" ‖ left ‖ right); odd node promoted; n == 1 the
 * single leaf; n == 0 -> DNA_V2_EMPTY_NAMES ("NDS.E.NAMES.v1").
 * @return 0 / -1.
 */
int dna_v2_names_root(const dna_v2_name_row_t *rows, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]);

/** BINARY name order (SQLite's default BLOB collation): <0 / 0 / >0. */
int dna_v2_name_cmp(const uint8_t *a, size_t a_len,
                    const uint8_t *b, size_t b_len);

/* ── treasury_root (final pre-testnet wipe, W-A) ───────────────────────
 * The keyless, locked treasury pools (`v2_treasury`): one balance per
 * pool id, seeded from the genesis document. A leg of system_state_root
 * (the 8th, last) and of system_payload_root (the 5th, last). */

/** leaf = SHA3-512("NDS.TRLEAF.v1" ‖ pool_id(4 BE) ‖ balance(8 BE)).
 *  @return 0 / -1. */
int dna_v2_treasury_leaf_hash(uint32_t pool_id, uint64_t balance,
                              uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * treasury_root over `v2_treasury` rows, STRICTLY ASCENDING pool_id
 * (equal or descending neighbours reject — insertion order can never
 * reach the root); inner = SHA3-512("NDS.TRNODE.v1" ‖ left ‖ right);
 * odd node promoted; n == 1 the single leaf; n == 0 ->
 * DNA_V2_EMPTY_TREASURY.
 * @return 0 / -1 (NULL, bad order, allocation or digest failure).
 */
int dna_v2_treasury_root(const uint32_t *pool_ids, const uint64_t *balances,
                         size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/* ── token_root ─────────────────────────────────────────────────────── */
#define DNA_V2_TOKEN_ID_LEN   64
#define DNA_V2_TOKEN_STR_MAX  1024  /* per-string sanity cap (name/symbol/fp) */

typedef struct {
    uint8_t     token_id[DNA_V2_TOKEN_ID_LEN];  /* canonical key */
    const char *name;        size_t name_len;
    const char *symbol;      size_t symbol_len;
    const char *creator_fp;  size_t creator_fp_len;
    uint8_t     decimals;
    uint8_t     flags;
    uint64_t    supply;
    uint64_t    block_height;
} dna_v2_token_leaf_t;

/** Leaf hash per the header table. @return 0 / -1 (NULL, over-cap string). */
int dna_v2_token_leaf_hash(const dna_v2_token_leaf_t *leaf,
                           uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * token_root over leaves that MUST be strictly ascending by token_id
 * (byte-lexicographic). Equal or descending neighbors reject (duplicate /
 * non-canonical order — insertion order can never influence the root
 * because the only accepted order is the sorted one). n == 0 yields the
 * tagged empty-tokens root. @return 0 / -1.
 */
int dna_v2_token_root(const dna_v2_token_leaf_t *leaves, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]);

/* ── validator_set_root (S3) ────────────────────────────────────────── */

/**
 * Merkle root over the per-epoch validator-set snapshot commitments.
 *
 * leaf  = SHA3-512("NDS.VSLEAF.v1" ‖ epoch(8 BE) ‖ snapshot_hash[64])
 * inner = SHA3-512("NDS.VSNODE.v1" ‖ left[64] ‖ right[64])
 *
 * Same Merkle rules as every other tree here: `epochs` must be STRICTLY
 * ASCENDING (equal or descending neighbours reject — that covers both a
 * duplicate epoch and a non-canonical order, so insertion order can never
 * influence the root); an unpaired odd node is PROMOTED unchanged, never
 * duplicated; n == 1 yields the single leaf; n == 0 yields the existing
 * tagged empty root DNA_V2_EMPTY_VSET.
 *
 * `snapshot_hashes[i]` is the dna_vset_hash of the snapshot governing
 * epoch `epochs[i]`. This function never decodes a snapshot — it commits
 * to the hash the persistence layer already verified.
 *
 * @return 0 / -1 (NULL args, bad order, allocation or digest failure).
 */
int dna_v2_vset_root(const uint64_t *epochs,
                     const uint8_t (*snapshot_hashes)[DNA_V2_ROOT_LEN],
                     size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * One validator_set_root leaf, the SAME bytes dna_v2_vset_root computes
 * inline for every row (HF-9 WP2, plan §4.2 row L7 and §12 T-5):
 *
 *   leaf = SHA3-512("NDS.VSLEAF.v1" ‖ epoch(8 BE) ‖ snapshot_hash[64])
 *
 * dna_v2_vset_root calls this function, so the Merkle root of every
 * generation up to 5 and the keyed-trie value of the HF-9 leg L7 cannot
 * differ. @return 0 / -1 (NULL args, digest failure).
 */
int dna_v2_vset_leaf_hash(uint64_t epoch,
                          const uint8_t snapshot_hash[DNA_V2_ROOT_LEN],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/* ── attendance_root (tokenomics-v3 P1, D-4 / S-2) ─────────────────────
 *
 * Two layers, matching the vset leg's shape exactly:
 *   1. `dna_v2_attendance_digest` — ONE plain hash per epoch over every
 *      `v2_attendance` row (voter_id ASC), computed by the witness at
 *      the epoch boundary and stored in `v2_attendance_epoch.digest`.
 *   2. `dna_v2_attendance_root` — a Merkle root over EVERY committed
 *      `v2_attendance_epoch` row (epoch_start ASC), the leg this file
 *      composes into `system_state_root`.
 * Same Merkle rules as every other tree here: strictly ascending
 * epoch_start (duplicates reject); an unpaired odd node PROMOTED, never
 * duplicated; n == 1 yields the single leaf; n == 0 yields the tagged
 * empty root DNA_V2_EMPTY_ATTENDANCE.
 */

/** One `v2_attendance` row, canonical order = voter_id ASC. */
typedef struct {
    uint8_t  voter_id[32];
    uint64_t signed_count;
    uint64_t last_signed_height;
} dna_v2_attendance_row_t;

/**
 * The per-epoch digest: SHA3-512("NDS.ATTEP.v1" ‖ epoch_start(8 BE) ‖
 * n(4 BE) ‖ Σ_{rows ASC} (voter_id[32] ‖ signed_count(8 BE) ‖
 * last_signed_height(8 BE))). `rows` MUST be strictly ascending by
 * voter_id (duplicates reject) — n == 0 is legal (an epoch with no
 * attendance row yet) and hashes over zero rows, no special case.
 * @return 0 / -1 (NULL out, bad order, digest failure).
 */
int dna_v2_attendance_digest(uint64_t epoch_start,
                             const dna_v2_attendance_row_t *rows, size_t n,
                             uint8_t out[DNA_V2_ROOT_LEN]);

/** leaf = SHA3-512("NDS.ATLEAF.v1" ‖ epoch_start(8 BE) ‖ digest[64]). */
int dna_v2_attendance_leaf_hash(uint64_t epoch_start,
                                const uint8_t digest[DNA_V2_ROOT_LEN],
                                uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * attendance_root over `v2_attendance_epoch` rows, STRICTLY ASCENDING
 * epoch_start (duplicates reject); inner = SHA3-512("NDS.ATNODE.v1" ‖
 * left ‖ right); n == 0 -> DNA_V2_EMPTY_ATTENDANCE.
 * @return 0 / -1.
 */
int dna_v2_attendance_root(const uint64_t *epoch_starts,
                           const uint8_t (*digests)[DNA_V2_ROOT_LEN],
                           size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/* ── storage_root (storage reward v1) ──────────────────────────────────
 * Decision 2026-10-04-storage-reward-approved.md; exact bytes
 * docs/plans/2026-10-04-storage-reward-bytes.md items 1-6 (copied in the
 * "Composition preimages" block above). Archive reward (decision
 * 2026-10-05-archive-reward-bytes-approved.md; bytes doc
 * docs/plans/2026-10-05-archive-reward-bytes.md items 1-5): FOUR trees —
 * the registry (leaf v2), the frozen storage sets, the reports, the
 * published segment list — composed into ONE leg, storage_root
 * ("NDS.STOR.v2"), which is the 9th leg of system_state_root v5. Same
 * Merkle rules as every other tree here. Pure; no database. */

/** The storage set cap (design rev 2.2 F3: storage set max 256). */
#define DNA_V2_STORAGE_SET_MAX     256u
/** Longest report bitmap: ceil(DNA_V2_STORAGE_SET_MAX / 8). */
#define DNA_V2_STORAGE_BITMAP_MAX  32u

/* HF-9 (plan docs/plans/approved/2026-11-04-hf9.md §8.7, D17 report 2
 * finding 3): the three constants above and DNA_V2_STORAGE_HOLDERS below
 * are HISTORICAL — their names and values keep governing every generation
 * <= 5 path (set cap, bitmap length, XOR selector count). The three
 * CAPACITY constants below size buffers and bound readers of committed
 * rows ONLY; the generation-6 rule values (member cap, bitmap length of
 * the set, copies R) are passed to generation-6 code explicitly, never
 * read from a compile maximum. Operator: "2 b - evet 1024 storage girsin"
 * (cap 1024, docs/plans/decisions/2026-11-04-hf9-scope.md); copies 4..16
 * (D4). */
/** Largest storage set the buffers hold (generation-6 member cap 1024). */
#define DNA_V2_STORAGE_SET_CAP      1024u
/** Largest report bitmap the buffers hold: ceil(SET_CAP / 8). */
#define DNA_V2_STORAGE_BITMAP_CAP   128u
/** Largest holder list the buffers hold (param 25 maximum, 16). */
#define DNA_V2_STORAGE_HOLDERS_CAP  16u

/** The generation-6 RULE values (the vote constants of D6, plan §7.1:
 *  cap 1024): the member cap and the report bitmap length a set / report
 *  of generation 6 is held to. Named apart from the buffer capacities
 *  above (equal today) so a rule never reads as "whatever the buffers
 *  hold"; generation-6 code takes these (or the value limits_at returns)
 *  as its limit. */
#define DNA_V2_STORAGE_SET_LIMIT_GEN6     1024u
#define DNA_V2_STORAGE_BITMAP_LIMIT_GEN6  128u
_Static_assert(DNA_V2_STORAGE_SET_LIMIT_GEN6 <= DNA_V2_STORAGE_SET_CAP &&
               DNA_V2_STORAGE_BITMAP_LIMIT_GEN6 <= DNA_V2_STORAGE_BITMAP_CAP &&
               DNA_V2_STORAGE_BITMAP_LIMIT_GEN6 ==
                   (DNA_V2_STORAGE_SET_LIMIT_GEN6 + 7u) / 8u,
               "the generation-6 limits fit the buffers");

/** Registry row status byte (bytes doc item 1; 0 is invalid). */
#define DNA_V2_STORAGE_ACTIVE      ((uint8_t)1)
#define DNA_V2_STORAGE_EXITING     ((uint8_t)2)
#define DNA_V2_STORAGE_RELEASED    ((uint8_t)3)

/** The exit release UTXO's synthetic slot (bytes doc item 6). Kind 0x11
 *  and index 201 were repo-scanned 2026-10-04: the kinds in use are 0x01
 *  (UNDELEGATE release), 0x10 (graduation), 0x20/0x21 (retired), 0x22
 *  (payday), 0x23 (graduation delegation release); the indices are
 *  0..15 (wire outputs), 100, 200, 400 + i, [2^30, 2^31). */
#define DNA_V2_STORAGE_EXIT_KIND     ((uint8_t)0x11)
#define DNA_V2_STORAGE_EXIT_OUT_IDX  ((uint32_t)201)

/** One storage registry row; canonical order = node_fp ASC. */
typedef struct {
    uint8_t  node_fp[DNA_V2_ROOT_LEN];   /* SHA3-512(node_pk)           */
    uint8_t  payee_fp[DNA_V2_ROOT_LEN];  /* the OWNER since HF-6 (§11.2) */
    uint64_t bond;
    uint8_t  status;                     /* DNA_V2_STORAGE_ACTIVE..     */
    uint64_t registered_height;
    uint64_t exit_height;
    uint32_t fail_streak;                /* archive bytes item 4        */
    uint64_t grace_until;                /* K9: no probe / no pay while
                                          * the epoch start < this     */
} dna_v2_storage_node_row_t;

/** leaf = SHA3-512("NDS.STLEAF.v2" ‖ node_fp[64] ‖ payee_fp[64] ‖
 *  bond(8 BE) ‖ status(1) ‖ registered_height(8 BE) ‖ exit_height(8 BE)
 *  ‖ fail_streak(4 BE) ‖ grace_until(8 BE)) — archive bytes item 4
 *  (replaces the v1 leaf; grace_until per K9, decision 2026-10-05-
 *  storage-reward-is-for-archive.md, any u64 encoded as given).
 *  @return 0 / -1 (NULL, status outside 1..3). */
int dna_v2_storage_node_leaf_hash(const dna_v2_storage_node_row_t *row,
                                  uint8_t out[DNA_V2_ROOT_LEN]);

/** registry_root over rows STRICTLY ascending by node_fp (equal or
 *  descending neighbours reject); inner "NDS.STRNODE.v1"; odd node
 *  promoted; n == 1 the leaf; n == 0 -> DNA_V2_EMPTY_STORAGE_REG.
 *  @return 0 / -1. */
int dna_v2_storage_registry_root(const dna_v2_storage_node_row_t *rows,
                                 size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/** S(H) = SHA3-512("NDS.STSET.v1" ‖ epoch_start(8 BE) ‖ count(4 BE) ‖
 *  node_fps[0..count−1]). node_fps STRICTLY ascending (duplicates
 *  reject); count 0 legal (node_fps may be NULL); count >
 *  DNA_V2_STORAGE_SET_MAX refused. @return 0 / -1. */
int dna_v2_storage_set_hash(uint64_t epoch_start,
                            const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                            size_t count, uint8_t out[DNA_V2_ROOT_LEN]);

/** The same S(H) with the member limit passed explicitly (HF-9 plan §8.7:
 *  generation-6 code gets its limit as an argument): identical bytes and
 *  identical checks; `max_count` (<= DNA_V2_STORAGE_SET_CAP) replaces the
 *  compiled 256. dna_v2_storage_set_hash is this with 256. @return 0 / -1
 *  (also max_count > DNA_V2_STORAGE_SET_CAP). */
int dna_v2_storage_set_hash_lim(uint64_t epoch_start,
                                const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                                size_t count, size_t max_count,
                                uint8_t out[DNA_V2_ROOT_LEN]);

/** sets leaf = SHA3-512("NDS.STSLEAF.v1" ‖ epoch_start(8 BE) ‖
 *  set_hash[64]). @return 0 / -1. */
int dna_v2_storage_sets_leaf_hash(uint64_t epoch_start,
                                  const uint8_t set_hash[DNA_V2_ROOT_LEN],
                                  uint8_t out[DNA_V2_ROOT_LEN]);

/** sets_root over (epoch_start, S(H)) pairs, STRICTLY ascending
 *  epoch_start; inner "NDS.STSNODE.v1"; n == 0 ->
 *  DNA_V2_EMPTY_STORAGE_SETS. @return 0 / -1. */
int dna_v2_storage_sets_root(const uint64_t *epoch_starts,
                             const uint8_t (*set_hashes)[DNA_V2_ROOT_LEN],
                             size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/** One committed storage report; canonical order = (epoch_start, seat)
 *  ASC. bitmap[bitmap_len..] is not hashed. */
typedef struct {
    uint64_t epoch_start;
    uint32_t seat;
    uint8_t  set_hash[DNA_V2_ROOT_LEN];  /* S(H)                        */
    uint16_t bitmap_len;                 /* 0..the generation's bitmap limit
                                          * (32 up to generation 5, 128 from
                                          * 6); the buffer holds the capacity */
    uint8_t  bitmap[DNA_V2_STORAGE_BITMAP_CAP];
} dna_v2_storage_report_t;

/** leaf = SHA3-512("NDS.STREP.v1" ‖ epoch_start(8 BE) ‖ seat(4 BE) ‖
 *  set_hash[64] ‖ bitmap_len(2 BE) ‖ bitmap[bitmap_len]). Takes the
 *  bytes as given: bitmap_len == ceil(count/8) and zero unused bits are
 *  the CALLER's checks. @return 0 / -1 (NULL, bitmap_len >
 *  DNA_V2_STORAGE_BITMAP_MAX). */
int dna_v2_storage_report_leaf_hash(const dna_v2_storage_report_t *rep,
                                    uint8_t out[DNA_V2_ROOT_LEN]);

/** The same leaf with the bitmap limit passed explicitly (<=
 *  DNA_V2_STORAGE_BITMAP_CAP); dna_v2_storage_report_leaf_hash is this
 *  with 32. @return 0 / -1. */
int dna_v2_storage_report_leaf_hash_lim(const dna_v2_storage_report_t *rep,
                                        size_t max_bitmap,
                                        uint8_t out[DNA_V2_ROOT_LEN]);

/** The same reports_root with the bitmap limit passed explicitly (<=
 *  DNA_V2_STORAGE_BITMAP_CAP); dna_v2_storage_reports_root is this with 32.
 *  @return 0 / -1. */
int dna_v2_storage_reports_root_lim(const dna_v2_storage_report_t *reps,
                                    size_t n, size_t max_bitmap,
                                    uint8_t out[DNA_V2_ROOT_LEN]);

/** reports_root over reports STRICTLY ascending by (epoch_start, seat)
 *  (an equal pair or a descending neighbour rejects); inner
 *  "NDS.STRPNODE.v1"; n == 0 -> DNA_V2_EMPTY_STORAGE_REPORTS.
 *  @return 0 / -1. */
int dna_v2_storage_reports_root(const dna_v2_storage_report_t *reps,
                                size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/** storage_root = SHA3-512("NDS.STOR.v2" ‖ registry_root ‖ sets_root ‖
 *  reports_root ‖ segments_root) — archive bytes item 5 (the 3-leg
 *  "NDS.STOR.v1" form is replaced). @return 0 / -1. */
int dna_v2_storage_root(const uint8_t registry_root[DNA_V2_ROOT_LEN],
                        const uint8_t sets_root[DNA_V2_ROOT_LEN],
                        const uint8_t reports_root[DNA_V2_ROOT_LEN],
                        const uint8_t segments_root[DNA_V2_ROOT_LEN],
                        uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-9 storage_root v3 = SHA3-512("NDS.STOR.v3" ‖ registry_root ‖
 *  sets_root ‖ reports_root ‖ segments_root) — the "NDS.STOR.v2" layout
 *  under the new tag (plan §6, AD-4). Under generation 6 registry_root is
 *  the trie root of leg L5 and segments_root that of L6 (nodus_witness_
 *  v2_trie.h); sets_root and reports_root are unchanged. A NEW function:
 *  dna_v2_storage_root is unchanged. @return 0 / -1. */
int dna_v2_storage_root_v3(const uint8_t registry_root[DNA_V2_ROOT_LEN],
                           const uint8_t sets_root[DNA_V2_ROOT_LEN],
                           const uint8_t reports_root[DNA_V2_ROOT_LEN],
                           const uint8_t segments_root[DNA_V2_ROOT_LEN],
                           uint8_t out[DNA_V2_ROOT_LEN]);

/* ── archive reward (storage reward v1 rev 4) ──────────────────────────
 * Decision 2026-10-05-archive-reward-bytes-approved.md; design
 * docs/plans/2026-10-05-archive-reward-design.md rev 4; bytes
 * docs/plans/2026-10-05-archive-reward-bytes.md items 1-3 and §6 (copied
 * in the "Composition preimages" block above). Pure; no database. */

/** Blocks per segment P = one payday period of 24 epochs (design rev 4:
 *  "each payday period (17,280 blocks) is one file"; decision 2026-10-05-
 *  storage-reward-is-for-archive.md item 2). A compile-time CONSTANT of
 *  the preimage (bytes item 1: count = 17280), not a chain parameter: at
 *  the shipped DNAC_EPOCH_LENGTH (720) it is exactly 17280 — asserted in
 *  ledger_roots_v2.c — so production bytes are unchanged. It follows the
 *  epoch length only so the Genesis Protocol short-epoch build
 *  (-DDNAC_EPOCH_LENGTH=15: P = 360) can publish a segment inside a
 *  harness run; the KATs are production-E only. */
#define DNA_V2_SEGMENT_BLOCKS        (24u * DNAC_EPOCH_LENGTH)
/** Holders per segment R (decision 2026-10-05-storage-reward-is-for-
 *  archive.md K4: R = 3). */
#define DNA_V2_STORAGE_HOLDERS       3u
/** fail_streak at which a member is skipped for placement (K2: 3) — the
 *  OLD rule's limit. From the first height at which a row of chain setting
 *  28 (STORAGE_FAIL_LIMIT, value 3..72) is in effect the limit is that
 *  value, passed to dna_v2_segment_holders_hrw as an argument; this
 *  constant is the limit of generations up to 5 (dna_v2_segment_holders,
 *  below), of the generation-6 transition and of a chain without such a
 *  row. */
#define DNA_V2_STORAGE_FAIL_LIMIT    3u
/** Probe samples per target per epoch (K3: 3) — off-chain. */
#define DNA_V2_STORAGE_SAMPLES       3u
/** The probe nonce length (bytes §6). */
#define DNA_V2_STORAGE_NONCE_LEN     32u

/** Root(k) over EXACTLY DNA_V2_SEGMENT_BLOCKS 64-byte header hashes
 *  hashes[0] = hash[(k−1)·P + 1] … hashes[P−1] = hash[k·P] (bytes item
 *  1). Refuses k == 0 and a k whose last height k·P overflows u64.
 *  @return 0 / -1 (NULL, bad k, allocation). */
int dna_v2_segment_root(uint64_t k,
                        const uint8_t (*hashes)[DNA_V2_ROOT_LEN],
                        uint8_t out[DNA_V2_ROOT_LEN]);

/** segment leaf = SHA3-512("NDS.STSGLEAF.v1" ‖ k(8 BE) ‖ root[64]).
 *  @return 0 / -1. */
int dna_v2_segment_leaf_hash(uint64_t k,
                             const uint8_t root[DNA_V2_ROOT_LEN],
                             uint8_t out[DNA_V2_ROOT_LEN]);

/** segments_root over (k, Root(k)) pairs STRICTLY ascending k (an equal
 *  or descending neighbour rejects); inner "NDS.STSGNODE.v1"; odd node
 *  promoted; n == 1 the leaf; n == 0 -> DNA_V2_EMPTY_STORAGE_SEGS.
 *  @return 0 / -1. */
int dna_v2_segments_root(const uint64_t *ks,
                         const uint8_t (*roots)[DNA_V2_ROOT_LEN],
                         size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/** A(k) = SHA3-512("NDS.STASGN.v1" ‖ root[64]) (bytes item 3).
 *  @return 0 / -1. */
int dna_v2_segment_assign_key(const uint8_t root[DNA_V2_ROOT_LEN],
                              uint8_t out[DNA_V2_ROOT_LEN]);

/** holders(k) (bytes item 3): among the n members (node_fps[i] =
 *  SHA3-512(node_pk), fail_streaks[i] its frozen streak), the at most
 *  DNA_V2_STORAGE_HOLDERS with fail_streak < DNA_V2_STORAGE_FAIL_LIMIT
 *  whose A XOR node_fp is smallest as a 64-byte big-endian integer.
 *  out_idx[0..*n_out) receives their indices into node_fps in ASCENDING
 *  distance (rank 0 = closest); *n_out = min(3, eligible members), 0
 *  when none is eligible. The input order does not matter. Two equal
 *  node_fps anywhere in the list are refused (no tie rule exists — the
 *  registry key makes them impossible). n <= DNA_V2_STORAGE_SET_MAX.
 *  @return 0 / -1. */
int dna_v2_segment_holders(const uint8_t a_key[DNA_V2_ROOT_LEN],
                           const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                           const uint32_t *fail_streaks, size_t n,
                           size_t out_idx[DNA_V2_STORAGE_HOLDERS],
                           size_t *n_out);

/* ── HF-9 rendezvous selector (plan §8.3, AD-5; Kurultay 55 A5 / F-9 /
 *    F-10; HRW paper, Thaler & Ravishankar 1998, p. 6 eq. (9), p. 9) ───
 *
 *   score(k, m) = SHA3-512("NDS.STHRW.v1" zero-padded to 16 ‖ A(k)[64] ‖
 *                          node_fp[64])           — 144-byte preimage;
 *   object first, server second (the argument order of eq. (9)); the
 *   score function is SHA3-512 by the operator's decision D2 ("3 a puan
 *   sha3 ile hesaplansin"), replacing the paper's 31-bit LCG (16); the
 *   paper's tie theorem is NOT transferred.
 *   Order: DESCENDING score compared as 64-byte big-endian unsigned
 *   integers (memcmp order, the form of seg_distance); equal scores ->
 *   the HIGHER node_fp (memcmp) ranks first (paper p. 9: "the server with
 *   the highest S_i"). The same total order serves the full recomputation
 *   and every retained-assignment update. */

/** score(k, m) of the preimage above. @return 0 / -1 (NULL). */
int dna_v2_segment_score(const uint8_t a_key[DNA_V2_ROOT_LEN],
                         const uint8_t node_fp[DNA_V2_ROOT_LEN],
                         uint8_t out[DNA_V2_ROOT_LEN]);

/** The ONE rank comparator of the selector: > 0 when (score_a, fp_a)
 *  ranks BEFORE (score_b, fp_b) (higher score; equal scores -> higher
 *  fp), < 0 when after, 0 only when both pairs are byte-equal. Every
 *  64-byte argument is compared in full with memcmp. */
int dna_v2_hrw_rank_cmp(const uint8_t score_a[DNA_V2_ROOT_LEN],
                        const uint8_t fp_a[DNA_V2_ROOT_LEN],
                        const uint8_t score_b[DNA_V2_ROOT_LEN],
                        const uint8_t fp_b[DNA_V2_ROOT_LEN]);

/** holders_hrw(k, set, R): among the n members (node_fps STRICTLY
 *  ascending — checked once, O(n), a duplicate or a descending neighbour
 *  anywhere in the list, eligible or not, refuses; fail_streaks[i] its
 *  frozen streak), the first `copies` eligible members (fail_streak <
 *  `fail_limit`) in the rank order above. `fail_limit` is an EXPLICIT
 *  argument, >= 1: the limit of the storage rule in force at the boundary
 *  of the set (chain setting 28 STORAGE_FAIL_LIMIT; DNA_V2_STORAGE_FAIL_
 *  LIMIT = 3 under the old rule and for every call that replays
 *  generation 5 -> 6). `copies` is an
 *  EXPLICIT argument, 1..DNA_V2_STORAGE_HOLDERS_CAP; n <=
 *  DNA_V2_STORAGE_SET_CAP. out_idx[0..*n_out) receives their indices into
 *  node_fps, rank 0 first; *n_out = min(copies, eligible members), and
 *  with fewer eligible than `copies` the available positions are filled
 *  without reading a nonexistent R-th score. The result does not depend
 *  on the input order beyond the strict-ascent requirement. This is the
 *  full-recompute reference (tests, the edge's E-s2, the checker); the
 *  retained-assignment updates use the same comparator.
 *  @return 0 / -1 (NULL, fail_limit 0, copies or n out of range,
 *  duplicate / non-ascending list, hash failure; *n_out is 0 then). */
int dna_v2_segment_holders_hrw(const uint8_t a_key[DNA_V2_ROOT_LEN],
                               const uint8_t (*node_fps)[DNA_V2_ROOT_LEN],
                               const uint32_t *fail_streaks, size_t n,
                               uint32_t fail_limit, size_t copies,
                               size_t out_idx[DNA_V2_STORAGE_HOLDERS_CAP],
                               size_t *n_out);

/** OFF-CHAIN probe sample (bytes §6): x_i = SHA3-512("NDS.STSAMP.v1" ‖
 *  nonce[32] ‖ target_fp[64] ‖ i(4 BE)). Never a consensus input — the
 *  ONE implementation the probe client and the KAT share.
 *  @return 0 / -1. */
int dna_v2_storage_sample_x(const uint8_t nonce[DNA_V2_STORAGE_NONCE_LEN],
                            const uint8_t target_fp[DNA_V2_ROOT_LEN],
                            uint32_t i, uint8_t out[DNA_V2_ROOT_LEN]);

/** OFF-CHAIN probe sample indices (bytes §6 + Clarifications): block
 *  index = BE u64 of x_i[0..8) mod B — a 0-based POSITION in the target's
 *  eligible blocks in ascending height (not a height); part index = BE
 *  u32 of x_i[8..12) mod parts_total, 0-based. B == 0 (no eligible block
 *  → no probe, bit 0) and parts_total == 0 (impossible: a block has >= 1
 *  part) are refused. Either out pointer may be NULL.
 *  @return 0 / -1. */
int dna_v2_storage_sample_index(const uint8_t x[DNA_V2_ROOT_LEN],
                                uint64_t eligible_blocks,
                                uint32_t parts_total,
                                uint64_t *block_index,
                                uint32_t *part_index);

/** exit_id = SHA3-512("NDS.STEXIT.v1" ‖ chain_id[32] ‖
 *  u32be(DNA_DOMAIN_CORE) ‖ release_height(8 BE) ‖ node_fp[64]).
 *  @return 0 / -1. */
int dna_v2_storage_exit_id(const uint8_t chain_id[DNA_CHAIN_ID_LEN],
                           uint64_t release_height,
                           const uint8_t node_fp[DNA_V2_ROOT_LEN],
                           uint8_t out[DNA_V2_ROOT_LEN]);

/** nullifier = SHA3-512(exit_id[64] ‖ DNA_V2_STORAGE_EXIT_KIND ‖
 *  u32be(DNA_V2_STORAGE_EXIT_OUT_IDX)). @return 0 / -1. */
int dna_v2_storage_exit_nullifier(const uint8_t exit_id[DNA_V2_ROOT_LEN],
                                  uint8_t out[DNA_V2_ROOT_LEN]);

/* ── DomainHead + domains_root ──────────────────────────────────────── */
typedef struct {
    uint32_t domain_id;
    uint8_t  domain_state_root[DNA_V2_ROOT_LEN];
    uint64_t domain_height;
    uint64_t last_updated_global_height;
    uint32_t ruleset_version;
    uint8_t  status;
} dna_v2_domain_head_t;

#define DNA_V2_DOMHEAD_ENC_LEN 89  /* id(4)+root(64)+h(8)+lu(8)+rv(4)+st(1) */

/** Canonical 89-byte field encoding (no tag; the tag joins in the hash). */
int dna_v2_domain_head_encode(const dna_v2_domain_head_t *head,
                              uint8_t out[DNA_V2_DOMHEAD_ENC_LEN]);

/** SHA3-512("NDS.DOMHEAD.v1" ‖ the 89 encoded bytes). */
int dna_v2_domain_head_hash(const dna_v2_domain_head_t *head,
                            uint8_t out[DNA_V2_ROOT_LEN]);

/**
 * domains_root over a GENERIC domain list (any count ≥ 1 — never
 * hard-coded to two): strictly ascending domain_id (duplicates reject),
 * heads[0].domain_id MUST be DNA_DOMAIN_SYSTEM (SYSTEM always present).
 * Leaves are the DomainHead hashes; tree per the header's Merkle rules
 * with the "NDS.DOMNODE.v1" inner tag. @return 0 / -1.
 */
int dna_v2_domains_root(const dna_v2_domain_head_t *heads, size_t n,
                        uint8_t out[DNA_V2_ROOT_LEN]);

/* ── Composition ────────────────────────────────────────────────────── */
/** 8 legs under "NDS.SYS.v4" (W-A: treasury_root appended LAST; was 7
 *  legs under "NDS.SYS.v3", root-layout round K2). */
int dna_v2_system_root(const uint8_t validator_root[64],
                       const uint8_t delegation_root[64],
                       const uint8_t chain_config_root[64],
                       const uint8_t validator_set_root[64],
                       const uint8_t domain_registry_root[64],
                       const uint8_t manifest_root[64],
                       const uint8_t attendance_root[64],
                       const uint8_t treasury_root[64],
                       uint8_t out[DNA_V2_ROOT_LEN]);

/** storage reward v1: 9 legs under "NDS.SYS.v5" — the 8 legs of
 *  dna_v2_system_root in the same order, storage_root APPENDED last.
 *  A NEW function: dna_v2_system_root ("NDS.SYS.v4") is unchanged and
 *  stays the composition before the storage activation height. */
int dna_v2_system_root_v5(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/** tokenomics-v3 P2 (P2-8): gained the 7th leg `accrual_root` and a new
 *  composition tag "NDS.CORE.v2" (was "NDS.CORE.v1"). */
int dna_v2_core_root(const uint8_t utxo_root[64],
                     const uint8_t token_root[64],
                     const uint8_t pools_root[64],
                     const uint8_t claims_root[64],
                     const uint8_t name_root[64],
                     const uint8_t supply_root[64],
                     const uint8_t accrual_root[64],
                     uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-9 core_state_root v4 = SHA3-512("NDS.CORE.v4" ‖ utxo_root ‖
 *  token_root ‖ pools_root ‖ claims_root ‖ name_root ‖ supply_root ‖
 *  accrual_root) — the same seven legs in the same order as
 *  "NDS.CORE.v2" under the new tag (plan §6, D23). Under generation 6
 *  utxo_root, token_root, claims_root and name_root are the trie roots of
 *  legs L1-L4; pools, supply and accrual are unchanged. A NEW function:
 *  dna_v2_core_root is unchanged. @return 0 / -1. */
int dna_v2_core_root_v4(const uint8_t utxo_root[64],
                        const uint8_t token_root[64],
                        const uint8_t pools_root[64],
                        const uint8_t claims_root[64],
                        const uint8_t name_root[64],
                        const uint8_t supply_root[64],
                        const uint8_t accrual_root[64],
                        uint8_t out[DNA_V2_ROOT_LEN]);

int dna_v2_global_root(const uint8_t domains_root[64],
                       uint8_t out[DNA_V2_ROOT_LEN]);

/* ── SYSTEM runtime-owned genesis payload root (Ledger V2 S5) ─────────
 *
 * Tag "NDS.SYSPAYL.v3" (16 bytes, zero-padded — S5 JUDGMENT tag; the
 * root-layout round K2 moved it from "NDS.SYSPAYL.v1" to "v2" because
 * the epoch_state leg left the preimage; W-A moved it to "v3" because
 * treasury_root joined it).
 *
 *   system_payload_root = SHA3-512("NDS.SYSPAYL.v3" ‖ validator_root
 *       ‖ delegation_root ‖ chain_config_root ‖ validator_set_root
 *       ‖ treasury_root)                                     — 5 legs
 *
 * This is dna_v2_system_root MINUS the THREE container-lifetime legs
 * (domain_registry_root, manifest_root, attendance_root) under a
 * DISTINCT tag. attendance_root is empty at genesis exactly like
 * domreg/manifest, so it is excluded for the same reason and the
 * genesis-cycle argument below is unchanged. treasury_root is SEEDED at
 * genesis from the document (W-A) and commits no manifest, so it is a
 * runtime payload leg — appended LAST, the same position it takes in
 * the full composition. It exists to break the
 * genesis cycle: a DomainManifest's `genesis_state_root` is defined as
 * the domain's RUNTIME-OWNED genesis payload root — it never covers a
 * structure that commits that domain's own manifest, so
 *   payload → manifest hash → registry root → FINAL system root
 * is a DAG, not a cycle. (The native supply_root is NOT a leg here:
 * issuance belongs to DNA_CORE, whose payload root IS its full
 * core_state_root — no self-reference exists for CORE, so the generic
 * rule holds trivially.) The FINAL SYSTEM DomainHead.state_root remains
 * the full 8-leg dna_v2_system_root. At domain ACTIVATION the payload
 * root is the value compared against the registry-committed
 * genesis_state_root (the runtime's optional payload_root hook —
 * nodus_witness_runtime.h; a runtime without the hook compares its
 * state_root directly). */
int dna_v2_system_payload_root(const uint8_t validator_root[64],
                               const uint8_t delegation_root[64],
                               const uint8_t chain_config_root[64],
                               const uint8_t validator_set_root[64],
                               const uint8_t treasury_root[64],
                               uint8_t out[DNA_V2_ROOT_LEN]);

/* ── HF-7 roots (snapshot design §8.9, S1-S8) ──────────────────────────
 * Normative byte spec: docs/plans/2026-09-11-nodus-ledger-snapshot-
 * design.md §8.9 FINAL (APPROVED by the operator 2026-10-15; Kurultay #24,
 * decisions/2026-10-15-kurultay-24-summary.md). Package P1a: pure
 * functions, NO caller — inert until the HF-7 wiring (P1c) selects them
 * by rule-set generation. Every v5 / v1 function above is unchanged.
 *
 * Common rules (§8.9 C1-C7) as they apply here:
 *   - every integer is range-checked against the item's STATED range; a
 *     value outside it is refused (-1) — never truncated or wrapped (C3).
 *     Row integers are taken as uint64_t even where the preimage width is
 *     narrower (kind u8, fail_streak u32) so that the caller's SQLite
 *     INTEGER is passed through unnarrowed and this layer refuses it; a
 *     negative SQLite value cast to uint64_t is >= 2^63 and is refused —
 *     EXCEPT S7's expiry_height, whose stated range is 1..2^64-1 (a -1
 *     cast to u64 is in range): the v2_replay CHECK (typeof integer AND
 *     >= 1, schema S19) is the guard against a negative stored expiry;
 *   - S6 reuses dna_v2_domain_head_t (uint32_t / uint8_t fields): the
 *     CALLER range-checks domain_id, ruleset_version and status before
 *     narrowing into it;
 *   - rows MUST arrive strictly ascending by the stated key (C5); an
 *     equal or descending neighbour is refused, never sorted silently;
 *   - Merkle per C6 (tagged_merkle — odd node carried up unchanged,
 *     n == 1 the leaf itself); empty set per C7 (the tagged empty root).
 *
 * Return convention (the file's): 0 on success, -1 on any refusal (NULL,
 * range, order, duplicate, allocation, digest). No partial root. */

/** 2^63 − 1: the upper bound of every "0..2^63−1" / "1..2^63−1" range. */
#define DNA_V2_HF7_U63_MAX ((uint64_t)0x7FFFFFFFFFFFFFFFull)

/** S1 — one `v2_balance_copy` row. Key (epoch_start, validator_fp,
 *  owner_fp, kind). */
typedef struct {
    uint64_t epoch_start;                 /* 0..2^63−1                   */
    uint8_t  validator_fp[DNA_V2_ROOT_LEN];
    uint8_t  owner_fp[DNA_V2_ROOT_LEN];
    uint64_t kind;                        /* {0, 1}; encoded as u8       */
    uint64_t amount;                      /* 0..2^63−1                   */
} dna_v2_bcopy_row_t;

/** S1 leaf = SHA3-512("NDS.BCLEAF.v1" ‖ epoch_start(8 BE) ‖
 *  validator_fp[64] ‖ owner_fp[64] ‖ kind(1) ‖ amount(8 BE)) — 161-byte
 *  preimage. @return 0 / -1 (NULL, a field outside its range). */
int dna_v2_bcopy_leaf_hash(const dna_v2_bcopy_row_t *row,
                           uint8_t out[DNA_V2_ROOT_LEN]);

/** S1 bcopy_root: tagged Merkle over the leaves, rows STRICTLY ascending
 *  by (epoch_start, validator_fp, owner_fp, kind) — integers numerically,
 *  fingerprints by memcmp, field by field; inner "NDS.BCNODE.v1"; n == 0
 *  -> DNA_V2_EMPTY_BCOPY ("NDS.E.BCOPY.v1"). @return 0 / -1. */
int dna_v2_bcopy_root(const dna_v2_bcopy_row_t *rows, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]);

/** S2 vstat = SHA3-512("NDS.VSTAT.v1" ‖ active_count(8 BE)). The
 *  `validator_stats` 'active_count' row is MANDATORY: the caller passes
 *  NULL when the row is absent and that is refused (no empty tag exists).
 *  @return 0 / -1 (NULL = absent, active_count > 2^63−1). */
int dna_v2_vstat_hash(const uint64_t *active_count,
                      uint8_t out[DNA_V2_ROOT_LEN]);

/** S3 — one `v2_storage_set_members` row. Key (epoch_start, node_fp). */
typedef struct {
    uint64_t epoch_start;                 /* 1..2^63−1                   */
    uint8_t  node_fp[DNA_V2_ROOT_LEN];
    uint64_t fail_streak;                 /* 0..2^32−1; encoded as u32   */
    uint64_t grace_until;                 /* 0..2^63−1                   */
} dna_v2_stmem_row_t;

/** S3 leaf = SHA3-512("NDS.SMLEAF.v1" ‖ epoch_start(8 BE) ‖ node_fp[64]
 *  ‖ fail_streak(4 BE) ‖ grace_until(8 BE)) — 100-byte preimage.
 *  @return 0 / -1 (NULL, a field outside its range). */
int dna_v2_stmem_leaf_hash(const dna_v2_stmem_row_t *row,
                           uint8_t out[DNA_V2_ROOT_LEN]);

/** S3 stmem_root: tagged Merkle over the leaves, rows STRICTLY ascending
 *  by (epoch_start, node_fp); inner "NDS.SMNODE.v1"; n == 0 ->
 *  DNA_V2_EMPTY_STMEM ("NDS.E.STMEM.v1"). @return 0 / -1. */
int dna_v2_stmem_root(const dna_v2_stmem_row_t *rows, size_t n,
                      uint8_t out[DNA_V2_ROOT_LEN]);

/** S4 system_state_root v6 = SHA3-512("NDS.SYS.v6" ‖ the nine
 *  "NDS.SYS.v5" legs in v5 order ‖ bcopy_root ‖ vstat ‖ stmem_root) —
 *  12 × 64 bytes after the tag. A NEW function: dna_v2_system_root_v5
 *  is unchanged. Each leg is an opaque 64-byte input. @return 0 / -1. */
int dna_v2_system_root_v6(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-9 system_state_root v7 = SHA3-512("NDS.SYS.v7" ‖ the twelve
 *  "NDS.SYS.v6" legs in v6 order) — 12 × 64 bytes after the tag, the same
 *  legs and order as dna_v2_system_root_v6 under the new tag (plan §6,
 *  AD-4). Under generation 6 validator_set_root is the trie root of leg
 *  L7, attendance_root that of L8 and storage_root the "NDS.STOR.v3"
 *  composition. A NEW function: dna_v2_system_root_v6 is unchanged. Each
 *  leg is an opaque 64-byte input. @return 0 / -1. */
int dna_v2_system_root_v7(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-10 system_state_root v8 = SHA3-512("NDS.SYS.v8" ‖ fourteen legs) —
 *  14 × 64 bytes after the tag (plan docs/plans/approved/2026-12-04-hf10.md
 *  §7.3, P-5 approved 2026-12-04: "legs 1-2 become L9 / L10 roots (same
 *  positions as system_legs_v4); the chain-config position takes the L13
 *  root; L11 and L12 are appended after SYS v7's last"). The legs, in
 *  order: validator_root (trie L9), delegation_root (L10),
 *  chain_config_root (L13), validator_set_root (L7), domain_registry_root,
 *  manifest_root, attendance_root (L8), treasury_root, storage_root
 *  ("NDS.STOR.v3"), bcopy_root, vstat, stmem_root — the twelve legs of
 *  "NDS.SYS.v7" in v7 order — then slash_record_root (L11) and
 *  committed_evidence_root (L12). A NEW function: dna_v2_system_root_v7 is
 *  unchanged. Each leg is an opaque 64-byte input. Tag collision scan
 *  (P-10, HF-10 WP1, `git grep -nF` at aac567f48): "NDS.SYS.v8" 0 lines in
 *  the tracked tree; docs/plans: the two HF-10 plan files only. SELF-
 *  CONSISTENT, not externally referenced; the independent oracle (T-4) is
 *  HF-10 WP7's, author != the C author. @return 0 / -1. */
int dna_v2_system_root_v8(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          const uint8_t slash_record_root[64],
                          const uint8_t committed_evidence_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-11 system_state_root v9 = SHA3-512("NDS.SYS.v9" ‖ sixteen legs) —
 *  16 × 64 bytes after the tag (plan docs/plans/approved/2026-12-09-
 *  hf11.md §2.5 step 6, the HF-10 v7 -> v8 rule: same constructor, same
 *  tag family, the new legs appended after the last). The legs, in order:
 *  the fourteen legs of "NDS.SYS.v8" in v8 order, then
 *  gov_proposal_root (trie L14) and gov_vote_root (L15). A NEW function:
 *  dna_v2_system_root_v8 is unchanged (a chain below generation 8 composes
 *  exactly what it did). Each leg is an opaque 64-byte input. SELF-
 *  CONSISTENT, not externally referenced; the independent oracle is
 *  another author's. @return 0 / -1. */
int dna_v2_system_root_v9(const uint8_t validator_root[64],
                          const uint8_t delegation_root[64],
                          const uint8_t chain_config_root[64],
                          const uint8_t validator_set_root[64],
                          const uint8_t domain_registry_root[64],
                          const uint8_t manifest_root[64],
                          const uint8_t attendance_root[64],
                          const uint8_t treasury_root[64],
                          const uint8_t storage_root[64],
                          const uint8_t bcopy_root[64],
                          const uint8_t vstat[64],
                          const uint8_t stmem_root[64],
                          const uint8_t slash_record_root[64],
                          const uint8_t committed_evidence_root[64],
                          const uint8_t gov_proposal_root[64],
                          const uint8_t gov_vote_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-10 committed-evidence leaf (trie leg L12, plan §5.5, §7.2, P-14
 *  approved) = SHA3-512("NDS.EVCOMMIT.v1" zero-padded to 16 ‖ hash[64] ‖
 *  evidence_height(8 BE)) — an 88-byte preimage; `evidence_height` is the
 *  evidence's OWN height, not the committing block's. This is the INNER
 *  hash D; the trie value is SHA3-512(0x00 ‖ D) (the D21 outer form,
 *  applied by nodus_witness_v2_trie.c as for the utxo leg). Tag collision
 *  scan (P-10, `git grep -nF` at aac567f48): "NDS.EVCOMMIT.v1" 0 lines in
 *  the tracked tree; docs/plans: the two HF-10 plan files only.
 *  @return 0 / -1. */
int dna_v2_evcommit_leaf_hash(const uint8_t hash[DNA_V2_ROOT_LEN],
                              uint64_t evidence_height,
                              uint8_t out[DNA_V2_ROOT_LEN]);

/** HF-10 slash-record leaf (trie leg L11, plan §6.2, P-5; field widths:
 *  operator "a", docs/plans/decisions/2026-12-04-hf10-blueteam-answers.md
 *  item 8) = SHA3-512("NDS.SLASHREC.v1" zero-padded to 16 ‖ validator_id[64]
 *  ‖ kind(1) ‖ infraction_height(8 BE) ‖ evidence_block(8 BE) ‖
 *  cut_boundary(8 BE) ‖ q(8 BE) ‖ status(1) ‖ cut_source(1) ‖
 *  cut_amount(8 BE)) — a 123-byte preimage in the §6.2 column order; the
 *  three small fields are one byte as in the validator leaf
 *  (nodus_witness_validator.c leaf encode), cut_source is 0 while the record
 *  is not cut. This is the INNER hash D; the trie value is
 *  SHA3-512(0x00 ‖ D), as for the committed-evidence leaf. kind and status
 *  must be 1 or 2 and cut_source 0, 1 or 2; anything else is -1. Tag
 *  collision scan (P-10, `git grep -nF` at be266a3c1): "NDS.SLASHREC.v1"
 *  appears only in HF-10 comments and tests.
 *  @return 0 / -1. */
int dna_v2_slashrec_leaf_hash(const uint8_t validator_id[DNA_V2_ROOT_LEN],
                              uint8_t kind, uint64_t infraction_height,
                              uint64_t evidence_block, uint64_t cut_boundary,
                              uint64_t q, uint8_t status, uint8_t cut_source,
                              uint64_t cut_amount,
                              uint8_t out[DNA_V2_ROOT_LEN]);

/** S5 segment leaf v2 = SHA3-512("NDS.STSGLEAF.v2" ‖ k(8 BE) ‖
 *  root[64] ‖ published_height(8 BE)) — 96-byte preimage. k and
 *  published_height each 1..2^63−1. dna_v2_segment_leaf_hash (v1) is
 *  unchanged. @return 0 / -1 (NULL, range). */
int dna_v2_segment_leaf_hash_v2(uint64_t k,
                                const uint8_t root[DNA_V2_ROOT_LEN],
                                uint64_t published_height,
                                uint8_t out[DNA_V2_ROOT_LEN]);

/** The chain-config history leaf (one `chain_config_history` row; the leaf
 *  of the legacy chain-config Merkle root and the value of trie leg L13) =
 *  SHA3-512(0x00 ‖ param_id(1) ‖ new_value(8 BE) ‖ effective_block(8 BE) ‖
 *  commit_block(8 BE) ‖ proposal_nonce(8 BE)) — a 34-byte preimage, the
 *  33-byte record behind a 0x00 leaf prefix. Every u64 is encoded as
 *  given: this function refuses nothing but a NULL `out` (the row checks
 *  belong to the readers, as they did where the leaf was computed before).
 *  @return 0 / -1 (NULL, digest failure). */
int dna_v2_chain_config_leaf_hash(uint8_t param_id, uint64_t new_value,
                                  uint64_t effective_block,
                                  uint64_t commit_block,
                                  uint64_t proposal_nonce,
                                  uint8_t out[DNA_V2_ROOT_LEN]);

/** S5 segments_root over v2 leaves, STRICTLY ascending k; inner tag
 *  "NDS.STSGNODE.v1" and empty root DNA_V2_EMPTY_STORAGE_SEGS UNCHANGED
 *  (§8.9 S5). dna_v2_segments_root (v1) is unchanged. @return 0 / -1. */
int dna_v2_segments_root_v2(const uint64_t *ks,
                            const uint8_t (*roots)[DNA_V2_ROOT_LEN],
                            const uint64_t *published_heights,
                            size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/** S6 DomainHead v2 head hash = SHA3-512("NDS.DOMHEAD.v2" ‖ the 89-byte
 *  dna_v2_domain_head_encode bytes ‖ last_upd_hash[64]) — 169-byte
 *  preimage. Every enc89 field takes its full type width (no range of
 *  its own in §8.9). dna_v2_domain_head_hash (v1) is unchanged.
 *  @return 0 / -1. */
int dna_v2_domain_head_hash_v2(const dna_v2_domain_head_t *head,
                               const uint8_t last_upd_hash[DNA_V2_ROOT_LEN],
                               uint8_t out[DNA_V2_ROOT_LEN]);

/** S6 domains_root over v2 head hashes: shape unchanged from
 *  dna_v2_domains_root — heads STRICTLY ascending by domain_id,
 *  heads[0].domain_id == DNA_DOMAIN_SYSTEM, n == 0 refused (no empty
 *  tag), inner "NDS.DOMNODE.v1". last_upd_hashes[i] belongs to heads[i].
 *  @return 0 / -1. */
int dna_v2_domains_root_v2(const dna_v2_domain_head_t *heads,
                           const uint8_t (*last_upd_hashes)[DNA_V2_ROOT_LEN],
                           size_t n, uint8_t out[DNA_V2_ROOT_LEN]);

/** S7 — one replay-relation row. Key tx_id; intent_id unique too. */
typedef struct {
    uint8_t  tx_id[DNA_V2_ROOT_LEN];
    uint8_t  intent_id[DNA_V2_ROOT_LEN];
    uint64_t expiry_height;               /* 1..2^64−1                   */
} dna_v2_replay_row_t;

/** S7 leaf = SHA3-512("NDS.RPLEAF.v1" ‖ tx_id[64] ‖ intent_id[64] ‖
 *  expiry_height(8 BE)) — 152-byte preimage. @return 0 / -1 (NULL,
 *  expiry_height == 0). */
int dna_v2_replay_leaf_hash(const dna_v2_replay_row_t *row,
                            uint8_t out[DNA_V2_ROOT_LEN]);

/** S7 replay_root: tagged Merkle over the leaves, rows STRICTLY ascending
 *  by tx_id (memcmp); a repeated intent_id anywhere in the set is refused
 *  (checked over a sorted copy of the intent_ids — the result does not
 *  depend on the sort's tie order, equal keys are byte-identical); a
 *  tx_id equal to another row's intent_id is NOT a conflict (uniqueness is
 *  per column). Inner "NDS.RPNODE.v1"; n == 0 -> DNA_V2_EMPTY_REPLAY
 *  ("NDS.E.REPLAY.v1"). @return 0 / -1. */
int dna_v2_replay_root(const dna_v2_replay_row_t *rows, size_t n,
                       uint8_t out[DNA_V2_ROOT_LEN]);

/** S8 global_state_root v2 = SHA3-512("NDS.GLOBAL.v2" ‖ domains_root[64]
 *  ‖ replay_root[64]). dna_v2_global_root (v1) is unchanged.
 *  @return 0 / -1. */
int dna_v2_global_root_v2(const uint8_t domains_root[64],
                          const uint8_t replay_root[64],
                          uint8_t out[DNA_V2_ROOT_LEN]);

/* ── HF-9 WP6 — the composition proof (plan docs/plans/approved/
 *    2026-11-04-hf9.md §10.3, AD-10; Kurultay 55 A13 / F-26 .. F-29) ──────
 *
 * A proof for a trie leg root `lr` (leg L1..L8 of the plan §4.2) up to the
 * AppHash: a list of steps, each a ProofOp-like element, the running value
 * `x` of one step being the value verified by the next (CometBFT v0.38.26
 * spec/abci/abci++_app_requirements.md:789-795: "the root hash for one
 * ProofOp is the value being verified for the next ProofOp in the list. The
 * root hash of the final ProofOp in the list should match the AppHash").
 * x starts as `lr`; the last x must equal the AppHash of header h + 1.
 *
 * Step kinds (plan §10.3 table):
 *   COMPOSE  tag, legs[n_legs], i      x := SHA3-512(tag ‖ legs[0] ‖ ... )
 *                                      with legs[i] == x required;
 *   HEAD     head[89], luh[64]         head[0..4) = the expected domain id
 *                                      (CORE 1 for L1-L4, SYSTEM 0 for L5-L8),
 *                                      head[4..68) == x;
 *                                      x := SHA3-512("NDS.DOMHEAD.v2" ‖ head
 *                                      ‖ luh);
 *   MERKLE   tag, n, i, sib[]          x is leaf i of an n-leaf tagged
 *                                      Merkle tree (inner tag "NDS.DOMNODE.v1"):
 *                                      at each level, i even and i + 1 < n:
 *                                      x := H(tag ‖ x ‖ sib); i odd:
 *                                      x := H(tag ‖ sib ‖ x); i = n - 1 with
 *                                      n odd: x unchanged (promoted); then
 *                                      n := ceil(n / 2), i := floor(i / 2)
 *                                      until n = 1; the number of sib entries
 *                                      must equal the number of pairings.
 *
 * The verifier takes the step sequence, the tags, the leg counts and the
 * positions from its COMPILED contract and refuses any step that differs
 * (the transported "tag" is checked, never trusted):
 *   L1-L4  COMPOSE CORE v4 (7 legs; i = 0 / 1 / 3 / 4), HEAD CORE, MERKLE,
 *          COMPOSE GLOBAL v2 (2 legs, i = 0);
 *   L5/L6  COMPOSE STOR v3 (4 legs; i = 0 / 3), COMPOSE SYS v7 (12 legs,
 *          i = 8), HEAD SYSTEM, MERKLE, COMPOSE GLOBAL v2;
 *   L7/L8  COMPOSE SYS v7 (12 legs; i = 3 / 6), HEAD SYSTEM, MERKLE,
 *          COMPOSE GLOBAL v2.
 * The positions are those of dna_v2_core_root_v4 (utxo, token, pools, claims,
 * name, supply, accrual), dna_v2_storage_root_v3 (registry, sets, reports,
 * segments) and dna_v2_system_root_v7 (validator, delegation, chain_config,
 * validator_set, domain_registry, manifest, attendance, treasury, storage,
 * bcopy, vstat, stmem). */
#define DNA_V2_PROOF_STEP_COMPOSE   1
#define DNA_V2_PROOF_STEP_HEAD      2
#define DNA_V2_PROOF_STEP_MERKLE    3
#define DNA_V2_PROOF_LEGS_MAX       16   /* the widest composition: SYS v9
                                          * (HF-11; SYS v8 has 14, v7 12)   */
#define DNA_V2_PROOF_STEPS_MAX      5    /* the longest sequence: L5 / L6   */
#define DNA_V2_PROOF_SIB_MAX        64   /* ceil(log2(2^64)): n is a u64    */

typedef struct {
    uint32_t t;                                  /* DNA_V2_PROOF_STEP_*     */
    uint8_t  tag[16];                            /* COMPOSE, MERKLE         */
    uint8_t  legs[DNA_V2_PROOF_LEGS_MAX][DNA_V2_ROOT_LEN]; /* COMPOSE       */
    uint32_t n_legs;                             /* COMPOSE                 */
    uint64_t i;                                  /* COMPOSE, MERKLE         */
    uint8_t  head[DNA_V2_DOMHEAD_ENC_LEN];       /* HEAD                    */
    uint8_t  luh[DNA_V2_ROOT_LEN];               /* HEAD                    */
    uint64_t n;                                  /* MERKLE                  */
    uint32_t n_sib;                              /* MERKLE                  */
    uint8_t  sib[DNA_V2_PROOF_SIB_MAX][DNA_V2_ROOT_LEN]; /* MERKLE          */
} dna_v2_proof_step_t;

/** The sibling path of leaf `i` in the tagged Merkle tree over `leaves`
 *  (`n` >= 1, `i` < n; inner tag `node_tag`, 16 bytes), the tree of
 *  dna_v2_domains_root_v2 with the odd node promoted: the siblings in level
 *  order (promoted levels contribute none) into `sib` (capacity `sib_cap`),
 *  their count in `*n_sib`, and the tree root in `root_out` (may be NULL).
 *  @return 0 / -1 (bad argument, `sib_cap` too small). */
int dna_v2_merkle_path(const uint8_t node_tag[16],
                       const uint8_t (*leaves)[DNA_V2_ROOT_LEN], size_t n,
                       size_t i, uint8_t (*sib)[DNA_V2_ROOT_LEN],
                       size_t sib_cap, size_t *n_sib,
                       uint8_t root_out[DNA_V2_ROOT_LEN]);

/** The MERKLE step rule above: from `leaf` at index `i` of an `n`-leaf tree
 *  with the siblings `sib[0..n_sib)` to the root `out`. n == 0, i >= n, more
 *  or fewer siblings than the pairings of (n, i), or `n_sib` above
 *  DNA_V2_PROOF_SIB_MAX refuse. @return 0 / -1. */
int dna_v2_merkle_apply(const uint8_t node_tag[16],
                        const uint8_t leaf[DNA_V2_ROOT_LEN], uint64_t n,
                        uint64_t i, const uint8_t (*sib)[DNA_V2_ROOT_LEN],
                        size_t n_sib, uint8_t out[DNA_V2_ROOT_LEN]);

/** Everything the builder reads, caller-owned (the snapshot's legs, plan
 *  §10.4): the seven CORE v4 legs, the four STOR v3 legs, the twelve SYS v7
 *  legs (sys[8] is the STOR v3 composition), the committed DomainHead rows
 *  in ascending domain_id with their last_upd_hash, and the replay root. */
typedef struct {
    const uint8_t (*core)[DNA_V2_ROOT_LEN];      /* 7                       */
    const uint8_t (*stor)[DNA_V2_ROOT_LEN];      /* 4                       */
    const uint8_t (*sys)[DNA_V2_ROOT_LEN];       /* 12, or 14 when sys_v8   */
    const dna_v2_domain_head_t *heads;           /* n_heads, ascending id   */
    const uint8_t (*luh)[DNA_V2_ROOT_LEN];       /* luh[j] belongs to heads[j] */
    size_t  n_heads;
    uint8_t replay[DNA_V2_ROOT_LEN];
    int     sys_v8;     /* HF-10: 1 = the SYSTEM composition is "NDS.SYS.v8"
                         * (14 legs in `sys`) and legs 9..13 exist; 0 (a
                         * zero-initialised struct) = "NDS.SYS.v7", legs
                         * 1..8, exactly the generation-6 behaviour       */
    int     sys_v9;     /* HF-11: 1 = the SYSTEM composition is "NDS.SYS.v9"
                         * (16 legs in `sys`) and legs 14..15 exist; takes
                         * precedence over sys_v8; 0 (a zero-initialised
                         * struct) leaves v7 / v8 exactly as before        */
} dna_v2_proof_legs_t;

/** Build the composition steps of leg `leg` (1..8) from `in`: the compiled
 *  sequence above, each COMPOSE copying the full leg list and requiring the
 *  running value to sit at its compiled position, the HEAD step the
 *  committed head of the leg's domain (whose domain_state_root must equal
 *  the running value), the MERKLE step the sibling path of that head's leaf
 *  among all heads, the last COMPOSE the replay root. `steps` holds
 *  DNA_V2_PROOF_STEPS_MAX entries; `*n_steps` is the count written. `lr_out`
 *  (may be NULL) receives the leg root the chain starts from and
 *  `app_hash_out` (may be NULL) the value the chain ends on, which the
 *  caller compares with the committed GLOBAL root. Any disagreement between
 *  the legs and the heads is -1 — never a proof of a different value.
 *  @return 0 / -1. */
int dna_v2_state_proof_cp_build(int leg, const dna_v2_proof_legs_t *in,
                                dna_v2_proof_step_t *steps, size_t *n_steps,
                                uint8_t lr_out[DNA_V2_ROOT_LEN],
                                uint8_t app_hash_out[DNA_V2_ROOT_LEN]);

/** Verify a composition chain: `steps` must be exactly the compiled
 *  sequence of leg `leg`, every step as the rules above require, and the
 *  last running value equal to `app_hash`. The caller has authenticated
 *  `app_hash` against the intended chain (the light client, header h + 1);
 *  nothing here trusts a value the response carries. @return 0 / -1. */
int dna_v2_state_proof_cp_verify(int leg, const uint8_t lr[DNA_V2_ROOT_LEN],
                                 const dna_v2_proof_step_t *steps,
                                 size_t n_steps,
                                 const uint8_t app_hash[DNA_V2_ROOT_LEN]);

/** HF-10 (plan §7.3: "Proof service leg range 1..8 -> 1..13 and the compiled
 *  step table gain SYS v8"): the same chain check over the SYSTEM generation-7
 *  compiled sequences. Legs 1..13; legs 1-4 are the CORE sequences of
 *  dna_v2_state_proof_cp_verify unchanged; legs 5-8 compose through
 *  "NDS.SYS.v8" (14 legs; positions 8, 8, 3, 6 as in v7); leg 9 validators
 *  SYS pos 0, leg 10 delegations pos 1, leg 11 slash records pos 12, leg 12
 *  committed evidence pos 13, leg 13 chain_config_history pos 2. Legs 1-4
 *  (CORE) have the SAME steps in both sequence tables (they never pass
 *  through a SYSTEM composition), so a chain of legs 1-4 verifies under
 *  either verifier. Every chain that passes through the SYSTEM composition
 *  (legs 5-13; legs 5 / 6 through STOR v3 first) is bound to its generation:
 *  one built with in->sys_v8 = 1 verifies ONLY here, one built with
 *  sys_v8 = 0 (legs 5-8) ONLY in dna_v2_state_proof_cp_verify, because the
 *  SYSTEM step's tag and leg count differ. @return 0 / -1. */
int dna_v2_state_proof_cp_verify_v8(int leg, const uint8_t lr[DNA_V2_ROOT_LEN],
                                    const dna_v2_proof_step_t *steps,
                                    size_t n_steps,
                                    const uint8_t app_hash[DNA_V2_ROOT_LEN]);

/** HF-11: the same chain check over the SYSTEM generation-8 compiled
 *  sequences: legs 1..15; legs 1-13 as in the v8 verifier but through
 *  "NDS.SYS.v9" (16 legs, the v8 positions); leg 14 proposals SYS pos 14,
 *  leg 15 votes pos 15. A chain built with in->sys_v9 = 1 verifies ONLY
 *  here (the SYSTEM step's tag and leg count differ). @return 0 / -1. */
int dna_v2_state_proof_cp_verify_v9(int leg, const uint8_t lr[DNA_V2_ROOT_LEN],
                                    const dna_v2_proof_step_t *steps,
                                    size_t n_steps,
                                    const uint8_t app_hash[DNA_V2_ROOT_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_LEDGER_ROOTS_V2_H */
