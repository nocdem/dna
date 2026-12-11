/**
 * @file nodus/tools/nodus_v2_gen_config.h
 * @brief O16A / D2 — the operator-facing TEXT form of a pure-V2 genesis
 *        config, and the parser that turns it into the struct the
 *        builder consumes.
 *
 * The struct this produces (`nodus_v2_gen_config_t`,
 * nodus_witness_v2_gen.h:251-280) has existed and been tested since
 * O15J Faz 1, but nothing outside the test suite could construct one:
 * there was no way for an operator to EXPRESS a genesis config. This
 * module is that expression, and nothing more. It decides no value, it
 * validates no genesis rule, and it applies no default to any field
 * that reaches `source_commit`.
 *
 * ── WHY A HAND-WRITTEN TEXT FORMAT AND NOT JSON ─────────────────────
 * The server's JSON loader is compiled only when json-c was found
 * (`NODUS_HAS_JSONC`, nodus/tools/nodus-server.c:101,
 * nodus/CMakeLists.txt:1797-1800). json-c is an OPTIONAL dependency.
 * A genesis ceremony that is performed exactly once, on seven hosts,
 * must not depend on which optional library each host's build happened
 * to find, so the format is parsed by this file and by nothing else.
 *
 * ── DETERMINISM (design invariant D-I5) ─────────────────────────────
 * The parser is a PURE FUNCTION OF THE FILE'S BYTES: the same file
 * produces the same struct on every machine, every locale and every
 * build. That is not a nicety here — `source_commit` is
 * SHA3-512(canonical encoding of this struct), it feeds the genesis
 * BlockID and therefore the chain id (nodus_witness_v2_gen.h:66-70), so
 * two operators whose parsers disagreed by one byte would derive two
 * chains and could never join each other. Every rule in the
 * implementation that exists to hold that property says so at its site.
 *
 * The consequences an operator sees, all of them deliberate:
 *   - Every malformed input is a REFUSAL naming the line number. There
 *     is no clamping, no truncation, no "best effort" value.
 *   - A duplicate key refuses. Not last-wins, not first-wins: two
 *     plausible precedence rules are two chains.
 *   - An unknown key refuses. A typo'd key must not derive a chain with
 *     a structural default sitting in the slot the operator meant to
 *     fill.
 *   - A missing key refuses. Absent is never zero.
 *
 * ── THE TWO FIELDS THE FILE MAY NOT NAME ────────────────────────────
 * `claim_start_height` and `claim_end_height` are set by this parser and
 * are NOT settable from the file; naming either is an unknown key. This
 * is NOT a hidden default. Each has exactly one legal value and
 * `gen_plan_build` refuses every other one (the claim window rule in
 * nodus_witness_v2_gen.c), so there is no alternative value a silent
 * default could be masking. A settable field with a one-element domain
 * would only give the operator a way to fail later, in the builder,
 * instead of never.
 *
 * `config_version` is the opposite case: REQUIRED in the file, and 5 is
 * its only legal value (general multisig retired 4 when the
 * [genesis_output] blocks arrived; the final pre-testnet wipe W-A had
 * retired 3 when the nine [treasury] blocks arrived; tokenomics-v3 P4
 * had deleted version 2, OBLIGATION atlas-dec-71525f3b). It is required rather than forced so
 * that a file written for a retired schema is refused instead of being
 * silently read as the new one.
 *
 * ── THE FORMAT ──────────────────────────────────────────────────────
 * Line-oriented ASCII. `#` begins a comment that runs to end of line.
 * Blank lines are ignored. `key = value`, with optional ' ' / '\t'
 * around the `=`. `[validator]`, `[allocation]` and `[treasury]` open a
 * repeated block; every key of the open block must appear exactly once
 * before the next block header or EOF. The five top-level keys must
 * appear before the first block header (after a header the open scope is
 * the block, and a top-level key is then simply not one of that block's
 * keys — i.e. an unknown key).
 *
 * `[treasury]` (W-A, decision 2026-09-28-treasury-pools-and-exact-self-
 * stake.md): one block per keyless treasury pool, EXACTLY nine, in pool
 * order 1..9 (the n-th block is pool n). A missing, tenth or out-of-order
 * block is refused; an empty pool is written as `balance = 0`, never
 * omitted.
 *
 * A complete, minimal example — one validator block shown; a derivable
 * config needs exactly DNAC_COMMITTEE_SIZE of them (Rule P.1,
 * nodus_witness_v2_gen.c:559-564), at least one allocation and the nine
 * treasury blocks (two shown):
 *
 *     # DNA Chain — cometbft genesis config (document version 5)
 *     config_version        = 5          # REQUIRED; 5 is the only value
 *     genesis_time_ms       = <UTC ms>   # REQUIRED
 *     initial_height        = 1          # REQUIRED (0 and 1 differ in
 *                                        # chain id)
 *     total_supply_raw      = 100000000000000000
 *     epoch_length          = 720
 *     blocks_per_year       = 6307200
 *     decimal_unit          = 100000000
 *     inflation_start_block = 0          # MUST be 0: the mint is gone
 *                                        # (tokenomics-v3 P2-4); any
 *                                        # other value is refused by
 *                                        # gen_plan_build. The key stays
 *                                        # required: it is a field of the
 *                                        # canonical genesis encoding.
 *     reward_pool_initial    = 20000000000000000  # optional, default
 *                                        # 200M × 10^8 (v2_gen.c
 *                                        # GEN_V3_REWARD_POOL_INITIAL);
 *                                        # Rule P.2: Σ allocations +
 *                                        # Σ self_stake + this +
 *                                        # Σ treasury balances ==
 *                                        # total_supply_raw
 *     payout_interval_epochs = 24        # optional, default 24; >= 1
 *     gas_price_raw_per_unit = 121       # optional, default 121 (W-C;
 *                                        # decision 2026-09-25-gas-
 *                                        # price.md); [0, 1000000], 0 =
 *                                        # the gas rule starts off
 *     token_create_fee_raw   = 100000000000  # optional, default 10^11
 *                                        # = 1 000 NODUS (W-C; decision
 *                                        # 2026-09-28-token-create-fee-
 *                                        # governance.md); [10^8, 10^15]
 *
 *     [validator]
 *     pubkey                     = <5184 lowercase hex chars>
 *     unstake_destination_pubkey = <5184 '0' characters — MUST be all
 *                                   zero on a genesis row (general
 *                                   multisig ONAY 2; gen_plan_build
 *                                   refuses anything else)>
 *     unstake_destination_fp     = <128 lowercase hex chars>
 *     self_stake                 = 1000000000000000
 *     commission_bps             = 500
 *
 *     [allocation]
 *     source_id    = <128 lowercase hex chars>
 *     dest_binding = <128 lowercase hex chars>
 *     amount       = 5000000000000
 *
 *     [treasury]
 *     pool_id = 1                        # pool order 1..9, one per block
 *     balance = 10000000000000000        # raw; 0 is legal
 *     ...                                # pools 2..8
 *     [treasury]
 *     pool_id = 9
 *     balance = 0                        # pools 5..9 hold 0: their coins
 *                                        # are [genesis_output] blocks to
 *                                        # the Foundation multisig address
 *                                        # (decision 2026-09-29-general-
 *                                        # multisig.md item 2; checked by
 *                                        # check_genesis_conf.sh)
 *
 *     [genesis_output]                   # config_version 5 (general
 *     owner  = <128 lowercase hex chars> # multisig): 0..64 blocks, FILE
 *     amount = 5000000000000000          # ORDER = each coin's index;
 *                                        # owner = an address (e.g. the
 *                                        # Foundation multisig), not
 *                                        # all-zero; amount 1..INT64_MAX;
 *                                        # counted by Rule P.2, NOT
 *                                        # claimable, seeded into
 *                                        # utxo_set at genesis
 *
 * `config_version` is REQUIRED and must be 5 (general multisig, decision
 * 2026-09-29-general-multisig.md ONAY 2; 4 under W-A/W-C is refused) or
 * 6 (HF-10 vesting lock mechanism: version 5 plus an OPTIONAL
 * `unlock_block` key, a base-10 integer 0 .. INT64_MAX, default 0, in a
 * [genesis_output] block ONLY). `unlock_block` under version 5, inside an
 * [allocation] block (claimable allocations cannot be locked), above
 * INT64_MAX or malformed is refused. The coin is spendable from height
 * unlock_block + 1. No schedule value is written by this tool.
 *
 * `config_version = 7` (mainnet genesis, plan 2026-12-11-mainnet-genesis
 * D1: the version-6 document for a chain BORN at a rule-set generation)
 * adds, and only under 7 (naming any of them under 5 or 6 is refused —
 * the encodings have no place for them and would drop them silently):
 *   - the top-level `birth_generation = <u32>`, REQUIRED, never
 *     defaulted (this build accepts 8);
 *   - `owner = <128 lowercase hex chars>` in EVERY [validator] block,
 *     REQUIRED — the owner address of that validator's self-delegation
 *     (the Foundation key layout input; not all-zero);
 *   - optional `[param]` blocks (`param_id = <u8>`, `value = <u64>`), one
 *     per GOVERNED parameter value the operator names (ids 4, 10-13, 15,
 *     19-21, 25); every governed id left unnamed takes this build's
 *     compiled default;
 *   - evidence_max_age_num_blocks / evidence_max_age_duration_ns default
 *     to the generation-7 vote-bound values (a late-born chain has no
 *     edge to install them); a named value that differs is refused.
 * The ruleset pins and the switch rows are NEVER the file's: the parser
 * calls nodus_witness_v2_gen_v7_fill_closure, which writes this build's
 * compiled tuples and literals into the document body so they are bound
 * into the chain id. `unlock_block` is accepted under 6 and 7.
 *
 * `unstake_destination_fp` is the destination ADDRESS as 128 lowercase
 * hex characters — a single-key SHA3-512(pubkey) or an M-of-N multisig
 * address (general multisig, decision 2026-09-29-general-multisig.md:
 * the genesis seats' bonds return to the Foundation multisig address).
 * The parser and the builder check its SHAPE only; the builder no longer
 * requires it to derive from `unstake_destination_pubkey` (a multisig
 * address derives from no single key). What it MEANS is the ceremony
 * checker's job (tools/genesis/check_genesis_conf.sh recomputes the
 * Foundation multisig address from its pubkeys + M).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_V2_GEN_CONFIG_H
#define NODUS_V2_GEN_CONFIG_H

#include "witness/nodus_witness_v2_gen.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Parse `path` into a heap-allocated config.
 *
 * The config struct is ~160 KB and its allocation array is variable
 * length; BOTH are allocated here and BOTH are owned by the returned
 * pointer (the struct's `allocs` field is declared const because the
 * BUILDER never writes through it, nodus_witness_v2_gen.h:279 — it is
 * not a statement about ownership). Release with
 * nodus_v2_gen_config_free and nothing else.
 *
 * On failure `*out_cfg` is left NULL, everything allocated so far is
 * released, and the reason — with the line number it was found on — has
 * been written to stderr. The file is typed by hand, once, by a human
 * under ceremony conditions: a refusal that does not name the line is a
 * refusal that costs an hour.
 *
 * The file must say `config_version = 5` (the only schema since general
 * multisig; a version-4, version-3 or version-2 file, and a file with no
 * version, is refused) and carry exactly nine `[treasury]` blocks in
 * pool order, plus 0..64 `[genesis_output]` blocks. The contract is WIDER than well-formedness, and
 * deliberately (register row R3-C1b-3): deriving the Comet
 * validator rows (`nodus_witness_v2_gen_v3_fill_comet_rows`) runs the
 * builder's SHARED genesis rules through `gen_plan_build`, so a
 * well-formed version-3 file whose configuration is not derivable is
 * refused HERE, with the builder's reason logged above the parser's line.
 * The version-3-only rules (`nodus_witness_v2_gen_v3_validate`) are still
 * the derivation's, not this parser's.
 *
 * @param path     the config file.
 * @param out_cfg  receives the parsed config on success.
 * @return 0 parsed; -1 refused (the reason is on stderr).
 */
int nodus_v2_gen_config_parse_file(const char *path,
                                   nodus_v2_gen_config_t **out_cfg);

/** Release a config produced by nodus_v2_gen_config_parse_file.
 *  NULL is a no-op. */
void nodus_v2_gen_config_free(nodus_v2_gen_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_V2_GEN_CONFIG_H */
