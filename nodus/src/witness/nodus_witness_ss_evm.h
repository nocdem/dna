/**
 * @file nodus_witness_ss_evm.h
 * @brief State sync SS-4: the EVM flat-table rebuild of a restored database
 *        with root recomputation (plan docs/plans/approved/2026-12-10-
 *        statesync.md §3.2 rows EVM flat tables / evm_code_refs /
 *        evm_trie_nodes, §5.4 item 3 d and f, U-13; K24 item 2: "a stored
 *        root is never proof").
 *
 * The stream carries evm_meta, evm_accounts, evm_slots, evm_code and
 * evm_tickets (class A). evm_trie_nodes and evm_code_refs are class C: never
 * shipped, rebuilt here. nodus_ss_evm_rebuild, inside the restore
 * transaction:
 *   1. per account (ascending addr): the storage trie is built from its
 *      evm_slots rows (key = slot, value = RLP of the 32-byte value, the
 *      encoding of the engine's mut_slot) into the node store
 *      (evm_trie_nodes); its root must equal the row's stored
 *      `storage_root` and the slot count its `storage_count`;
 *   2. the account trie from the account leaves (the engine's
 *      acct_leaf_build over the stored fields): root == evm_meta
 *      .account_trie_root;
 *   3. the tickets trie from evm_tickets (RLP([amount, dest_fp])): root ==
 *      evm_meta.tickets_root;
 *   4. code: every digest of an account with code has contiguous chunks of
 *      the engine's chunk size whose concatenation hashes to the digest
 *      (SHA3-512) and to every owner's code_hash (keccak256); evm_code_refs
 *      is written (refs = the number of accounts holding the digest); a
 *      chunk of a digest no account holds is a mismatch.
 * The encoders are the engine's own: nodus_witness_rt_evm.c exports them
 * (nodus_rt_evm_ss_*, declared here; thin wrappers, no change to the
 * engine's behaviour). Nothing outside the EVM tables is written.
 *
 * Copyright (c) 2026 nocdem — SPDX-License-Identifier: Apache-2.0
 */

#ifndef NODUS_WITNESS_SS_EVM_H
#define NODUS_WITNESS_SS_EVM_H

#include "witness/nodus_witness.h"

#include "evm/trie/evm_trie.h"
#include "evm/trie/evm_trie_rlp.h"

#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Rebuild and verify the EVM state of `R` (above). A database with no
 *  evm_meta row and empty flat tables passes (EVM not activated).
 *  @return 0 verified and rebuilt, 1 the rows disagree with the stored roots
 *  (`detail` says which), -1 local failure. */
int nodus_ss_evm_rebuild(nodus_witness_t *R, char *detail, size_t detail_cap);

/* ── exports of nodus_witness_rt_evm.c (thin wrappers over its statics) ── */

/** The engine's trie node store (evm_trie_nodes through ts_get / ts_put) over
 *  `db`. @return 0. */
int nodus_rt_evm_ss_trie_store(sqlite3 *db, evm_trie_store_t *out);
/** The account-trie leaf: RLP([nonce, balance, storage_root, code_hash,
 *  code_size, code_digest, storage_count]). @return 0 / -1. */
int nodus_rt_evm_ss_leaf_account(uint64_t nonce, const uint8_t balance[32],
                                 const uint8_t storage_root[64],
                                 const uint8_t code_hash[32],
                                 uint32_t code_size,
                                 const uint8_t code_digest[64],
                                 uint64_t storage_count, evm_trie_rlp_buf *b);
/** The storage-trie value of a slot: RLP of the minimal big-endian integer.
 *  @return 0 / -1. */
int nodus_rt_evm_ss_leaf_slot(const uint8_t value[32], evm_trie_rlp_buf *b);
/** The tickets-trie leaf: RLP([amount, dest_fp]). @return 0 / -1. */
int nodus_rt_evm_ss_leaf_ticket(uint64_t amount, const uint8_t dest_fp[64],
                                evm_trie_rlp_buf *b);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_WITNESS_SS_EVM_H */
