/**
 * Nodus — the start-up check on a lost chain database, and its marker
 *
 * One object for the three programs that run it before they open anything in
 * the data directory: core (nodus_server_init_ex), nodus-storage
 * (nodus_dht_ipc_open) and nodus-witness (tools/nodus-witness.c). No server
 * dependency: a data path in, a verdict out.
 *
 * Governing records: docs/plans/decisions/2026-10-01-nodus-component-split.md
 * item 9; docs/plans/approved/2026-12-22-new-dht-kademlia.md 9.2 (R23): only
 * the chain database is checked. The DHT's file is not: a node without it fills
 * it again from the network. nodus.db and channels.db of the old DHT are not
 * looked at.
 *
 * @file nodus_partial_wipe.h
 */

#ifndef NODUS_PARTIAL_WIPE_H
#define NODUS_PARTIAL_WIPE_H

#ifdef __cplusplus
extern "C" {
#endif

/**
 * May this node start on `data_path`? The genesis marker
 * (NODUS_PARTIAL_WIPE_GENESIS_MARKER, witness/nodus_witness_host.h) says that
 * the node has had a chain:
 *
 *   an interrupted first download (.bootstrap_in_progress)  → yes: the
 *                       witness cleans it up itself
 *   no marker                                              → yes
 *   the marker, and a chain database witness_<32 lowercase
 *                       hex digits>.db, the witness's own rule → yes
 *   the marker, and no chain database                      → NO
 *   the marker or the directory could not be read          → NO
 *
 * On NO one line on standard error (the units send it to the journal) says
 * what is missing, that the node will not start, and what to do.
 *
 * MUST be called BEFORE any database is opened or created.
 * @return 0 yes, -1 no.
 */
int nodus_server_check_partial_wipe(const char *data_path);

/**
 * Write the marker: the chain of this node is open. Called by both writers,
 * core and nodus-witness, when their chain is open and until it succeeds once.
 * Writing it again changes nothing.
 * @return 0 the marker is there; -1 it could not be written (the reason is on
 *         standard error): the check above does not protect this node yet.
 */
int nodus_server_write_genesis_marker(const char *data_path);

#ifdef __cplusplus
}
#endif

#endif /* NODUS_PARTIAL_WIPE_H */
