/**
 * @file shared/dnac/cmt_ss_snapshots.h
 * @brief cometbft @v0.38.27 `statesync/snapshots.go` ported to C — the
 *        snapshot pool: the snapshots peers advertised, which peers hold
 *        each, their ranking and the blacklists of rejected snapshots,
 *        formats and peers.
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §2.2 A4,
 * §2.3 DV-1 and DV-8, §5.2.
 *
 * ── PEERS ARE KEYED BY THEIR P2P ID ────────────────────────────────────
 * The reference's `p2p.ID` is here the NUL-terminated hex string
 * `cmt_p2p_peer_id` returns (CMT_P2P_ID_CAP bytes), as in the block sync
 * pool (cmt_bsync_pool.h). Nothing here holds a peer object.
 *
 * ── DEVIATIONS (labelled) ───────────────────────────────────────────────
 *   DV-1  the reference keys a snapshot by SHA-256 of (height, format,
 *         chunks, hash, metadata) (snapshots.go:14, :30-39). Here the key
 *         IS the full tuple, compared byte for byte (`cmt_ss_snapshot_same`):
 *         no hash, so no new primitive; equality of full tuples is at least
 *         as strong as equality of their hash. Node-local, no wire byte.
 *   DV-8  `GetPeer` picks a random peer (snapshots.go:130-136); here the
 *         peers of a snapshot are kept sorted by ID (as `GetPeers` returns
 *         them, :148-153) and `cmt_ss_pool_next_peer` walks them round
 *         robin, so a retry reaches a different peer and no randomness is
 *         drawn. Which peer is asked is not consensus.
 *   SS2-D1 MEMORY GUARDS the reference's maps do not have.
 *         (a) Pool capacity. Admission is the reference's and nothing is
 *         evicted: a peer is refused only over `recentSnapshots` = 10
 *         adverts (snapshots.go:88), or for a blacklisted format / peer /
 *         snapshot, and a known snapshot only records the peer. The
 *         reference's pool is therefore bounded by 10 x the connected peers:
 *         the switch bounds them (max_num_inbound_peers, default 40, and
 *         max_num_outbound_peers, default 10, config.go:572-575, :630; our
 *         port cmt_p2p_switch.h:186-187; plus the unconditional peers) and
 *         `RemovePeer` drops a disconnecting peer's adverts
 *         (snapshots.go:224-239). The capacity here is a value the reactor
 *         is given, never below 10 x (inbound + outbound + unconditional)
 *         (`cmt_ss_pool_min_capacity`; init refuses less), so for connected
 *         peers it is never the binding limit; it only stops a host that
 *         forgets `remove_peer` from growing the pool without bound.
 *         Worst case memory: capacity x the largest snapshot message
 *         (4 000 000 bytes), the reference's own figure at that bound.
 *         (b) Blacklists:
 *         the the newest CMT_SS_BLACKLIST_* entries (the
 *         oldest is forgotten first). A blacklisted SNAPSHOT is stored as
 *         a fixed 64-byte SHA3-512 digest of its length-prefixed tuple
 *         (height, format, chunks, hash, metadata), never as a copy (the
 *         metadata may be 4 000 000 bytes); the digest is only a blacklist
 *         lookup key, the live pool still compares full tuples (DV-1).
 *         Consequence: after more than the cap of rejections in ONE join
 *         an old rejected snapshot may be added again; the syncer's
 *         per-snapshot retry bound and the restore's failed-work bound
 *         (plan §5.4.2) still stop a join.
 *   SS2-D2 `Ranked` is `sort.Slice` with "default: false" (snapshots.go:
 *         158-188): equal elements come out in an unspecified order. Here
 *         the order is total: height desc, format desc, peer count desc,
 *         then hash, metadata and chunk count ascending as bytes. Only the
 *         ORDER among snapshots the reference ranks equal changes.
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * No clock, no randomness, no map: arrays scanned in order. Node-local; no
 * consensus input.
 *
 * Reference @v0.38.27: statesync/snapshots.go 255 lines
 * (/home/nocdem/refs/cometbft-v0.38.27; byte-identical in v0.38.26).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_SS_SNAPSHOTS_H
#define SHARED_DNAC_CMT_SS_SNAPSHOTS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_tmhash.h"        /* CMT_OK, CMT_TMHASH_SIZE */
#include "cmt_p2p_netaddr.h"   /* CMT_P2P_ID_CAP */

#ifdef __cplusplus
extern "C" {
#endif

/** reactor.go:24-25 — `recentSnapshots`: adverts kept per peer, and
 *  snapshots a serving node sends. */
#define CMT_SS_RECENT_SNAPSHOTS 10

/** SS2-D1. The default switch bounds (config.go:572-575; no unconditional
 *  peers) and the capacity derived from them. */
#define CMT_SS_DEFAULT_MAX_INBOUND_PEERS   40
#define CMT_SS_DEFAULT_MAX_OUTBOUND_PEERS  10
#define CMT_SS_DEFAULT_MAX_PEERS \
    (CMT_SS_DEFAULT_MAX_INBOUND_PEERS + CMT_SS_DEFAULT_MAX_OUTBOUND_PEERS)
#define CMT_SS_DEFAULT_POOL_CAPACITY \
    (CMT_SS_RECENT_SNAPSHOTS * CMT_SS_DEFAULT_MAX_PEERS)
#define CMT_SS_BLACKLIST_SNAPSHOTS  256
#define CMT_SS_BLACKLIST_PEERS      1024
#define CMT_SS_BLACKLIST_FORMATS    64

/**
 * snapshots.go:17-25 — `type snapshot struct`.
 * `hash` / `metadata` are VIEWS unless `owned` is non-NULL, in which case
 * both point into that one heap block (`cmt_ss_snapshot_copy`).
 * `trusted_app_hash` is the light-verified app hash of header S+1 (:24,
 * "populated by light client"), set by the syncer.
 */
typedef struct {
    uint64_t       height;
    uint32_t       format;
    uint32_t       chunks;
    const uint8_t *hash;
    size_t         hash_len;
    const uint8_t *metadata;
    size_t         metadata_len;
    uint8_t        trusted_app_hash[CMT_TMHASH_SIZE];
    size_t         trusted_app_hash_len;
    uint8_t       *owned;          /* C-only: backing store, or NULL */
} cmt_ss_snapshot_t;

/** C-only: a zeroed snapshot. */
void cmt_ss_snapshot_init(cmt_ss_snapshot_t *s);

/** C-only: deep copy of `src` into `dst` (hash, metadata, trusted hash).
 *  @return CMT_OK; CMT_FAULT on NULL or allocation failure. */
int cmt_ss_snapshot_copy(cmt_ss_snapshot_t *dst, const cmt_ss_snapshot_t *src);

/** C-only: frees the backing store and zeroes `s`. NULL is a no-op. */
void cmt_ss_snapshot_release(cmt_ss_snapshot_t *s);

/** snapshots.go:30-39 — `Key()` equality (DV-1): height, format, chunks,
 *  hash and metadata all equal. The trusted app hash is not part of it. */
bool cmt_ss_snapshot_same(const cmt_ss_snapshot_t *a, const cmt_ss_snapshot_t *b);

typedef struct {
    cmt_ss_snapshot_t snap;
    char            (*peers)[CMT_P2P_ID_CAP];   /* sorted ascending */
    size_t            npeers;
    size_t            peers_cap;
} cmt_ss_pool_entry_t;

/** snapshots.go:43-57 — `type snapshotPool struct`, as arrays. Private. */
typedef struct {
    cmt_ss_pool_entry_t *entries;
    size_t               n;
    size_t               cap;
    uint32_t             format_bl[CMT_SS_BLACKLIST_FORMATS];
    size_t               n_format_bl;
    char               (*peer_bl)[CMT_P2P_ID_CAP];
    size_t               n_peer_bl;
    uint8_t            (*snap_bl)[CMT_TMHASH_SIZE];   /* SHA3-512 digests */
    size_t               n_snap_bl;
    uint64_t             rr;                    /* DV-8 round-robin counter */
    size_t               capacity;              /* SS2-D1 memory guard */
} cmt_ss_pool_t;

/** snapshots.go:60-70 — `newSnapshotPool`. @return CMT_OK; CMT_FAULT. */
int cmt_ss_pool_init(cmt_ss_pool_t *p);

/** SS2-D1: `init` with an explicit capacity. @return CMT_OK; CMT_FAULT on
 *  NULL, zero capacity or allocation failure. `cmt_ss_pool_init` uses
 *  CMT_SS_DEFAULT_POOL_CAPACITY. */
int cmt_ss_pool_init_cap(cmt_ss_pool_t *p, size_t capacity);

/** SS2-D1: the least capacity that is never the binding limit for
 *  `max_peers` connected peers (inbound + outbound + unconditional):
 *  10 x max_peers. */
size_t cmt_ss_pool_min_capacity(uint32_t max_peers);

/** C-only: frees everything. NULL is a no-op. */
void cmt_ss_pool_free(cmt_ss_pool_t *p);

/**
 * snapshots.go:77-118 — `Add(peer, snapshot)`: false (CMT_OK, *added false)
 * when the format, the peer or the snapshot is blacklisted, when the peer
 * already has `recentSnapshots` adverts, when the snapshot is already
 * known (the peer is recorded either way, :92-103), or (SS2-D1, the memory
 * guard, never reached by connected peers within their bound) the pool is
 * at its capacity. `s` is copied.
 * @param added receives the reference's returned bool; may be NULL.
 * @return CMT_OK; CMT_REJECT for a peer id of CMT_P2P_ID_CAP bytes or more;
 *         CMT_FAULT on NULL or allocation failure.
 */
int cmt_ss_pool_add(cmt_ss_pool_t *p, const char *peer_id,
                    const cmt_ss_snapshot_t *s, bool *added);

/** snapshots.go:121-127 — `Best()`: a deep COPY of the best snapshot.
 *  @return true when the pool has one. */
bool cmt_ss_pool_best(cmt_ss_pool_t *p, cmt_ss_snapshot_t *out_copy);

/** snapshots.go:150-188 — `Ranked()`, element `rank` (0 = best) as a VIEW
 *  valid until the next call that changes the pool (SS2-D2 order).
 *  @return true when `rank` < the number of snapshots. */
bool cmt_ss_pool_ranked(cmt_ss_pool_t *p, size_t rank, cmt_ss_snapshot_t *out_view);

/** Number of snapshots in the pool. */
size_t cmt_ss_pool_count(const cmt_ss_pool_t *p);

/** snapshots.go:139-155 — `GetPeers(snapshot)`, one at a time: the number of
 *  peers of `s` (0 when unknown) ... */
size_t cmt_ss_pool_peer_count(const cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s);

/** ... and the `i`-th of them in ascending ID order. @return false past the end. */
bool cmt_ss_pool_peer_at(const cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s,
                         size_t i, char out[CMT_P2P_ID_CAP]);

/** snapshots.go:130-137 — `GetPeer(snapshot)` with DV-8: the next peer of
 *  `s` round robin. @return false when `s` has no peer (the reference's nil). */
bool cmt_ss_pool_next_peer(cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s,
                           char out[CMT_P2P_ID_CAP]);

/** snapshots.go:191-197 — `Reject(snapshot)`: blacklisted for good (SS2-D1). */
void cmt_ss_pool_reject(cmt_ss_pool_t *p, const cmt_ss_snapshot_t *s);

/** snapshots.go:201-209 — `RejectFormat(format)`. */
void cmt_ss_pool_reject_format(cmt_ss_pool_t *p, uint32_t format);

/** snapshots.go:212-222 — `RejectPeer(peerID)`: "" is a no-op. */
void cmt_ss_pool_reject_peer(cmt_ss_pool_t *p, const char *peer_id);

/** snapshots.go:224-229 — `RemovePeer(peerID)`: the peer may come back. */
void cmt_ss_pool_remove_peer(cmt_ss_pool_t *p, const char *peer_id);
#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_SS_SNAPSHOTS_H */
