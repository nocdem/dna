/**
 * @file nodus/src/witness/nodus_witness_v2_bundle.h
 * @brief Ledger V2 O15E Faz D — the canonical successor GENESIS BUNDLE.
 *
 * ═══ WHAT THIS IS ═══════════════════════════════════════════════════════
 * A fresh node joining a successor chain has no way to acquire the
 * successor's genesis over the legacy bootstrap path (a successor answers
 * no legacy w_chain_q — bootstrap.c:707-708), and it MUST NOT accept a
 * peer's claimed genesis on trust. The bundle is the byte material a
 * joiner needs to RE-DERIVE the genesis itself and prove it equals a
 * locally-pinned successor genesis BlockID.
 *
 * ═══ WHY IT IS PERSISTED AT DERIVATION TIME, NOT REBUILT ════════════════
 * The genesis-time rows CANNOT be reconstructed from committed state once
 * the successor has produced even one block: Rule N attendance mutates
 * `validators` every block (the O15C seam runs the attendance writer
 * inside the apply transaction), and CHAIN_CONFIG envelopes add
 * `chain_config_history` rows. Filtering current rows back to their
 * genesis shape would be fabrication. So the seam serializes the exact
 * genesis-time bytes ONCE, immediately after genesis commits and before
 * any block can be produced, into the immutable `v2_genesis_bundle` row.
 * Serving reads those bytes; a successor DB without the row fails closed
 * as a bootstrap source. This mirrors Faz B's envelope-byte persistence.
 *
 * ═══ INTEGRITY MODEL ════════════════════════════════════════════════════
 * The bundle is NOT trusted for being well-formed. Since Z-07 (HF-11 P1)
 * the joiner no longer replants the carried rows: it DERIVES the six
 * tables and the manifest from the carried document with the producer's
 * own seeder, the document must hash to the joiner's LOCAL pin
 * (operator-supplied, never wire-settable), the derived ledger must
 * reproduce the document's app_hash, and the derived frame must equal the
 * received frame byte for byte. The bundle is therefore a TRANSPORT for
 * the document plus a redundancy check, not a source of state — no
 * KAFADAN gate applies (nothing crypto-committed is defined here).
 *
 * ═══ CANONICAL LAYOUT (R3 W3, D-24 rev 4 (2); K2; final wipe W-A) ══════
 *   magic "NDS.GBUNDLE.v5\0\0" (16 B) ‖ manifest_len u32 BE ‖ manifest ‖
 *   table_count u32 BE (= 6: validators, delegations,
 *   chain_config_history, supply_tracking, validator_stats,
 *   v2_treasury — in THIS order) ‖ per table:
 *     name_len u16 BE ‖ name ‖ row_count u32 BE ‖ col_count u16 BE ‖
 *     per row (row_count of them), per column (col_count of them):
 *       type u8 (0 NULL / 1 INT / 2 TEXT / 3 BLOB — FLOAT rejects) ‖
 *       INT: 8 B BE ; TEXT/BLOB: len u32 BE ‖ bytes ; NULL: nothing
 *   ‖ doc_len u32 BE ‖ doc (the version-3 genesis DOCUMENT's canonical
 *     bytes)
 *   Rows are emitted in PRIMARY-KEY order (the table's ORDER BY), so two
 *   nodes serialize the same committed state to the same bytes.
 *
 * ═══ ROOT-LAYOUT ROUND (K2, 2026-09-25) — v3 → v4 ═══════════════════════
 * The `epoch_state` table is dropped from the schema, so the bundle
 * carries FIVE tables (was six) and the magic moved to
 * `NDS.GBUNDLE.v4\0\0`. A `NDS.GBUNDLE.v3\0\0` bundle is refused BY ITS
 * MAGIC ("version-3 bundle format, refused"), the same way the v1 magic
 * is below — never read as a v4 frame.
 *
 * ═══ FINAL PRE-TESTNET WIPE, W-A (Fable F1) — v4 → v5 ═══════════════════
 * The keyless treasury pools (`v2_treasury`) are seeded by the genesis
 * DERIVATION and are a leg of the SYSTEM payload root ("NDS.SYSPAYL.v3")
 * the manifest commits. A joiner then did not derive (it replanted the
 * carried rows), so the bundle had to carry them or the joiner's genesis
 * could not reproduce the pin: the bundle carries SIX tables and the
 * magic moved to `NDS.GBUNDLE.v5\0\0`. (Since Z-07 / HF-11 P1 a joiner
 * derives them itself and the carried tables are compared, not planted;
 * the format is unchanged.)
 * A `NDS.GBUNDLE.v4\0\0` bundle is refused BY ITS MAGIC ("version-4
 * bundle format, refused") — its chain's genesis document is version 3,
 * which this build does not read either.
 *
 * ═══ R3 W3 — THE MAGIC MOVED; THE OLD LANE CANNOT BE BUNDLED ════════════
 * R3 W3 moved the magic to `NDS.GBUNDLE.v3\0\0`. A version-2 chain (no stored
 * genesis DOCUMENT — D-19 rev 6 is v3-only) CANNOT be bundled at all:
 * `nodus_witness_v2_bundle_persist` refuses when there is no document to
 * carry, which is D-17 rev 10 (9)'s closure of the old lane applied here
 * — a chain that cannot serve a correct bundle must not claim to serve
 * one. `nodus_witness_v2_bundle_apply` refuses a bundle carrying the OLD
 * `NDS.GBUNDLE.v1\0\0` magic outright, logging "version-1 bundle format,
 * refused", before reading anything past it — an old-binary bundle is
 * refused BY ITS MAGIC, never by a short read further in. There is no
 * version-2 code path left in this file, and the version-2 engine
 * genesis it used to call (`nodus_witness_v2_genesis_ex`) no longer
 * exists — tokenomics-v3 P4 deleted it.
 * The version-2 DERIVATION (`nodus_witness_v2_gen_derive`), which after
 * R3 W3 derived with no persisted bundle, is DELETED by tokenomics-v3 P4
 * (OBLIGATION atlas-dec-71525f3b). The only derivation left,
 * `nodus_witness_v2_gen_derive_v3`, stores the document first and then
 * persists the bundle (its step 12). test_v2_bundle.c proves the refusal
 * above on a version-3 chain whose document was removed.
 *
 * ═══ THE VERSION-3 PIN, AND WHAT IT BINDS ═══════════════════════════════
 * `pin` is 32 bytes — the chain id (D-24 rev 4 (1); a version-3 chain has
 * no genesis BLOCK to pin a 64-byte BlockID to, D-19 rev 6). Accepting a
 * version-3 bundle requires TWO things to hold, not one: the stored
 * document's own `chain_id` field equals `pin` (the canonical-strict
 * reader, `nodus_witness_v2_gen_stored_doc`, already proves that field
 * hashes to the document itself), AND the document's `app_hash` field
 * equals the global root `nodus_witness_v2_genesis_cmt` ACTUALLY returned
 * from the ledger the joiner DERIVED from that document. The first
 * proves the document is intact; it does not prove the derived ledger is
 * the one the document claims. Both are required before anything is
 * renamed up. A third requirement binds what neither root covers: the
 * joiner's own serialization of the derived tables and manifest must
 * equal the received frame byte for byte (Z-07), so a bundle whose
 * tables were edited but whose untouched document still hashes to `pin`
 * is refused. A wrong pin, a malformed bundle or a tampered table leaves
 * the caller's scratch DB to discard, exactly as before.
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_V2_BUNDLE_H
#define NODUS_WITNESS_V2_BUNDLE_H

#include <stddef.h>
#include <stdint.h>

#include "witness/nodus_witness.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NODUS_V2_GBUNDLE_MAGIC   "NDS.GBUNDLE.v5\0\0"
#define NODUS_V2_GBUNDLE_MAGIC_LEN 16

/** The RETIRED five-table magic (final pre-testnet wipe, W-A): a v4
 * bundle carries no `v2_treasury`. Kept only so
 * `nodus_witness_v2_bundle_apply` names the refusal ("version-4 bundle
 * format, refused"), exactly like the v3/v1 magics below. Never written
 * by this build. */
#define NODUS_V2_GBUNDLE_MAGIC_V4_RETIRED "NDS.GBUNDLE.v4\0\0"

/** The RETIRED six-table magic (root-layout round K2, 2026-09-25): a v3
 * bundle carries `epoch_state`, which this build's schema no longer has.
 * Kept only so `nodus_witness_v2_bundle_apply` names the refusal
 * ("version-3 bundle format, refused"), exactly like the v1 magic below.
 * Never written by this build. */
#define NODUS_V2_GBUNDLE_MAGIC_V3_RETIRED "NDS.GBUNDLE.v3\0\0"

/** The RETIRED version-2 magic, kept only so `nodus_witness_v2_bundle_
 * apply` can name the reason a pre-R3-W3 bundle is refused ("version-1
 * bundle format, refused") instead of failing on a generic short read
 * further into the frame. Never written by this build. */
#define NODUS_V2_GBUNDLE_MAGIC_V1_RETIRED "NDS.GBUNDLE.v1\0\0"

/**
 * Build the canonical genesis bundle for the committed successor genesis
 * on `w` and persist it into the `v2_genesis_bundle` singleton row.
 *
 * Called ONCE, after the genesis commits and before any block production.
 * Fails closed and writes nothing if the genesis manifest or any base
 * table cannot be serialized, the row already exists with different
 * bytes, OR — R3 W3 — `w` has no stored genesis DOCUMENT under
 * "genesisDoc" (a version-2 chain, or a version-3 chain not yet at S14):
 * a chain that cannot carry a document cannot serve a correct bundle.
 *
 * @return 0 persisted (or idempotent match); -1 fault / refused.
 */
int nodus_witness_v2_bundle_persist(nodus_witness_t *w);

/**
 * Read the persisted bundle bytes (malloc'd; caller frees).
 *
 * @return 0 with out and len set; 1 no bundle row (fail-closed source);
 *         -1 fault.
 */
int nodus_witness_v2_bundle_get(nodus_witness_t *w,
                                uint8_t **out, size_t *len);

/**
 * Apply a received bundle to a FRESH successor DB `w2` (empty base
 * tables), re-derive the genesis, and require it to match `pin` — the
 * 32-byte chain id (D-24 rev 4 (1)). On success the DB carries the
 * committed successor genesis and its own persisted bundle row.
 *
 * Z-07 (HF-11 P1): NOTHING carried is planted. The six tables and the
 * manifest are DERIVED from the pin-checked document by
 * nodus_witness_v2_gen_seed_from_doc (the producer's own seeder), and the
 * frame the joiner would serialize from that derivation must equal the
 * received frame BYTE FOR BYTE — so the columns no committed root binds
 * (validator_stats, chain_config_history.created_at_unix, the
 * supply_tracking provenance columns, an extra delegations row, ...)
 * cannot be chosen by the sender, and the joiner never re-serves rows it
 * did not derive. Format `NDS.GBUNDLE.v5` is unchanged.
 *
 * On a rejection by magic, frame shape or pin, this function writes
 * NOTHING to `w2`. A refusal after that point (the seeder, genesis_cmt,
 * the chain_id / app_hash check, or the byte comparison above) leaves a
 * partly derived scratch database and persists no bundle row; "zero
 * trace" is then a property of the CALLER:
 * `nodus_witness_v2_join.c` (`join_adopt`) provides it by discarding the
 * whole scratch directory (`join_scratch_clear`) on every failure exit. A
 * direct caller that does not discard the scratch DB on a nonzero return
 * keeps the partial derivation.
 *
 * A bundle carrying the RETIRED version-2 magic is refused immediately,
 * logged "version-1 bundle format, refused" — there is no version-2
 * code path in this function (the version-2 engine genesis,
 * `nodus_witness_v2_genesis_ex`, was deleted by tokenomics-v3 P4).
 *
 * ORDER: frame walk (tables skipped) → the carried document's hash
 * against `pin` → nodus_witness_v2_gen_seed_from_doc (schema ladder,
 * chain-config table, SYSTEM seed, snapshots, registry, manifest) →
 * nodus_witness_v2_genesis_cmt → store the carried document under
 * "genesisDoc" → require BOTH the stored document's `chain_id` equal to
 * `pin` AND its `app_hash` equal to the global root genesis_cmt just
 * returned (the header's "what pin binds" note explains why both are
 * required) → require the locally serialized bundle to equal the received
 * one → persist it. The pin's OWN self-consistency (the carried document
 * decodes and hashes to `pin`) is checked BEFORE any write, because
 * genesis_cmt takes no pin parameter and is not idempotent-safe to call
 * on a pin that will turn out wrong.
 *
 * @param w2   fresh successor witness (chain DB created; any schema the
 *             migration ladder can reach S14 from).
 * @param bytes/len  the received bundle.
 * @param pin  the 32-byte chain id this joiner is pinned to.
 * @return 0 adopted; -1 rejected (wrong magic / wrong pin / malformed /
 *         tampered table / fault).
 */
int nodus_witness_v2_bundle_apply(nodus_witness_t *w2,
                                  const uint8_t *bytes, size_t len,
                                  const uint8_t pin[32]);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_V2_BUNDLE_H */
