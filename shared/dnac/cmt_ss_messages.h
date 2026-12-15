/**
 * @file shared/dnac/cmt_ss_messages.h
 * @brief cometbft @v0.38.27 `statesync/messages.go` +
 *        `proto/tendermint/statesync/types.proto` (its generated
 *        `types.pb.go` codec) ported to C — the four messages of the state
 *        sync channels 0x60 (snapshots) and 0x61 (chunks).
 *
 * Governing plan: docs/plans/approved/2026-12-10-statesync.md §2.2 A1/A2,
 * §2.4 AD-3/AD-4, §5.2 (package SS-2).
 *
 * ── THE WIRE (types.proto:6-37, types.pb.go:439-1545) ──────────────────
 *   Message { oneof sum {
 *     SnapshotsRequest  snapshots_request  = 1;  { }
 *     SnapshotsResponse snapshots_response = 2;  { uint64 height = 1;
 *                                                  uint32 format = 2;
 *                                                  uint32 chunks = 3;
 *                                                  bytes  hash = 4;
 *                                                  bytes  metadata = 5; }
 *     ChunkRequest      chunk_request      = 3;  { uint64 height = 1;
 *                                                  uint32 format = 2;
 *                                                  uint32 index = 3; }
 *     ChunkResponse     chunk_response     = 4;  { uint64 height = 1;
 *                                                  uint32 format = 2;
 *                                                  uint32 index = 3;
 *                                                  bytes  chunk = 4;
 *                                                  bool   missing = 5; } } }
 * Byte rules (the same generator as the block sync codec, cmt_bsync_msgs.h):
 *   · a present oneof member is ALWAYS framed, even when empty
 *     (SnapshotsRequest is `0a 00`);
 *   · a zero scalar and an EMPTY bytes field are OMITTED inside the body
 *     (types.pb.go:578-718);
 *   · a uint32 field decodes `m.F |= uint32(b&0x7F) << shift` — a value
 *     above 32 bits is TRUNCATED, not refused (types.pb.go:1151-1188, :1345-1370, :1433-1470);
 *   · a bytes field decodes `append(m.F[:0], …)` and a present-but-empty
 *     ChunkResponse.chunk becomes a NON-NIL empty slice
 *     (types.pb.go:1500-1503; Hash :1218-1221, Metadata :1252-1255) — `has_chunk` below is that "non-nil";
 *   · the last occurrence of a scalar or bytes field wins; the last sum
 *     occurrence wins and builds a FRESH member (types.pb.go:892-1052);
 *   · unknown fields are skipped, wire type 4 and a field number <= 0 are
 *     errors.
 *
 * ── CAPS (messages.go:12-17, reactor.go:64-81) ─────────────────────────
 * 0x60 carries at most `snapshotMsgSize = 4e6` bytes per message, 0x61
 * `chunkMsgSize = 16e6`. The REACTOR refuses a longer message before it is
 * decoded (cmt_ss_reactor.c), as the channel's RecvMessageCapacity does.
 *
 * ── DEVIATION (labelled) ────────────────────────────────────────────────
 *   SS2-D4 the chunk-count cap. The reference's default is 100 000
 *   (config.go:893); AD-3's metadata is 4 + 64·n bytes and travels in the
 *   4 000 000-byte snapshots message, so 100 000 chunks (6 400 004 bytes)
 *   cannot fit. The default here is 4 096 (plan §5.2, design G3) and
 *   `cmt_ss_max_chunks_fit` checks a configured value against the REAL
 *   marshalled size of a worst-case response. Validation itself is the
 *   reference's (messages.go:24-61): the hash is only required to be
 *   non-empty — a 64-byte rule is NOT added here (the app's OfferSnapshot
 *   decides what a hash must look like).
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * Pure functions of their arguments: no clock, no randomness, no map, no
 * allocation. Decoded byte fields are VIEWS into the input.
 *
 * ── taşınmadı (not ported), with the reason ────────────────────────────
 *   · types.pb.go's `String` / `Descriptor` / `XXX_*` / getters — Go
 *     reflection scaffolding.
 *
 * Reference @v0.38.27: statesync/messages.go 61 lines,
 * proto/tendermint/statesync/types.proto 37 lines, types.pb.go
 * (/home/nocdem/refs/cometbft-v0.38.27; the v0.38.26 tree is byte-identical
 * for these files, plan §2.1).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_SS_MESSAGES_H
#define SHARED_DNAC_CMT_SS_MESSAGES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_tmhash.h"   /* CMT_OK / CMT_REJECT / CMT_FAULT */

#ifdef __cplusplus
extern "C" {
#endif

/** reactor.go:19-22 — `SnapshotChannel`, `ChunkChannel`. */
#define CMT_SS_SNAPSHOT_CHANNEL 0x60
#define CMT_SS_CHUNK_CHANNEL    0x61

/** messages.go:12-17 — `snapshotMsgSize = int(4e6)`, `chunkMsgSize = int(16e6)`. */
#define CMT_SS_SNAPSHOT_MSG_SIZE ((size_t)4000000)
#define CMT_SS_CHUNK_MSG_SIZE    ((size_t)16000000)

/** SS2-D4 — plan §5.2: design G3's chunk-count cap. */
#define CMT_SS_DEFAULT_MAX_SNAPSHOT_CHUNKS 4096u

/** AD-3 / AD-4: the hash carried in `hash` is SHA3-512. Used only to size
 *  the worst case in `cmt_ss_max_chunks_fit`; validation does not enforce it. */
#define CMT_SS_HASH_SIZE CMT_TMHASH_SIZE

/** types.proto:7-12 — the oneof `sum`, by field number. NONE is an empty
 *  Message (the reference's nil `Sum`). */
typedef enum {
    CMT_SS_MSG_NONE               = 0,
    CMT_SS_MSG_SNAPSHOTS_REQUEST  = 1,
    CMT_SS_MSG_SNAPSHOTS_RESPONSE = 2,
    CMT_SS_MSG_CHUNK_REQUEST      = 3,
    CMT_SS_MSG_CHUNK_RESPONSE     = 4
} cmt_ss_msg_kind_t;

/**
 * One decoded (or to-be-encoded) Message. Only the fields of `kind` are
 * meaningful:
 *   SNAPSHOTS_RESPONSE : height, format, chunks, hash, metadata
 *   CHUNK_REQUEST      : height, format, index
 *   CHUNK_RESPONSE     : height, format, index, chunk, has_chunk, missing
 * After `cmt_ss_msg_unmarshal`, the byte views point into the input.
 * For marshalling, the caller sets the views; a CHUNK_RESPONSE with
 * `chunk_len == 0` writes no chunk field (types.pb.go:683).
 */
typedef struct {
    cmt_ss_msg_kind_t kind;
    uint64_t          height;
    uint32_t          format;
    uint32_t          chunks;
    uint32_t          index;
    const uint8_t    *hash;
    size_t            hash_len;
    const uint8_t    *metadata;
    size_t            metadata_len;
    const uint8_t    *chunk;
    size_t            chunk_len;
    bool              has_chunk;   /* the reference's `Chunk != nil` */
    bool              missing;
} cmt_ss_msg_t;

/** messages.go:19-61 — the reasons `validateMsg` refuses. */
typedef enum {
    CMT_SS_MSG_ERR_NONE                = 0,
    CMT_SS_MSG_ERR_NIL_MESSAGE         = 1,  /* :25-27 "message cannot be nil"      */
    CMT_SS_MSG_ERR_HEIGHT_ZERO         = 2,  /* :30-32, :34-36, :45-47              */
    CMT_SS_MSG_ERR_MISSING_HAS_CONTENT = 3,  /* :37-39 "missing chunk cannot have contents" */
    CMT_SS_MSG_ERR_CHUNK_NIL           = 4,  /* :40-42 "chunk cannot be nil"        */
    CMT_SS_MSG_ERR_NO_HASH             = 5,  /* :48-50 "snapshot has no hash"       */
    CMT_SS_MSG_ERR_NO_CHUNKS           = 6,  /* :51-53 "snapshot has no chunks"     */
    CMT_SS_MSG_ERR_EXCEEDS_MAX_CHUNKS  = 7,  /* :54-56 ErrExceedsMaxSnapshotChunks  */
    CMT_SS_MSG_ERR_UNKNOWN_TYPE        = 8   /* :57-59 default                      */
} cmt_ss_msg_err_t;

/** C-only: a zeroed message (kind NONE, no views). */
void cmt_ss_msg_init(cmt_ss_msg_t *m);

/** types.pb.go:719-861 — `Message.Size()`: the exact byte length
 *  `cmt_ss_msg_marshal` produces. 0 for kind NONE. */
size_t cmt_ss_msg_size(const cmt_ss_msg_t *m);

/**
 * types.pb.go:439-718 — `Message.Marshal()` with the member of `m->kind`.
 * @return CMT_OK; CMT_REJECT when it does not fit in `cap` or a view is
 *         NULL with a non-zero length; CMT_FAULT on NULL arguments.
 */
int cmt_ss_msg_marshal(const cmt_ss_msg_t *m, uint8_t *out, size_t cap,
                       size_t *out_len);

/**
 * types.pb.go:863-1545 — `Message.Unmarshal()` (file header rules). `out`
 * is re-initialised first. Byte fields are views into `in`.
 * @return CMT_OK; CMT_REJECT for bytes the generated decoder refuses;
 *         CMT_FAULT on NULL arguments.
 */
int cmt_ss_msg_unmarshal(const uint8_t *in, size_t len, cmt_ss_msg_t *out);

/**
 * messages.go:24-61 — `validateMsg(pb, maxSnapshotChunks)`.
 * @param err may be NULL; receives the reason (NONE on CMT_OK).
 * @return CMT_OK; CMT_REJECT; CMT_FAULT on a NULL message (the reference's
 *         "message cannot be nil" — err = NIL_MESSAGE).
 */
int cmt_ss_msg_validate(const cmt_ss_msg_t *m, uint32_t max_chunks,
                        cmt_ss_msg_err_t *err);

/**
 * SS2-D4 — the byte length of the largest SnapshotsResponse a node with
 * the cap `max_chunks` accepts under AD-3 (height and chunk count at their
 * widest varints, a 64-byte hash, 4 + 64·n bytes of metadata), computed by
 * `cmt_ss_msg_size` itself, wrapped in the Message framing. Never 0 for a
 * non-zero cap.
 */
size_t cmt_ss_snapshots_response_max_size(uint32_t max_chunks);

/** SS2-D4 — true when a response at the cap fits the 0x60 message cap
 *  (4 000 000 bytes, messages.go:12-17): 0 < max_chunks and the size above
 *  is <= CMT_SS_SNAPSHOT_MSG_SIZE. */
bool cmt_ss_max_chunks_fit(uint32_t max_chunks);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_SS_MESSAGES_H */
