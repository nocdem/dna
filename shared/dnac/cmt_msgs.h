/**
 * @file shared/dnac/cmt_msgs.h
 * @brief cometbft @v0.38.26 `consensus/msgs.go` and the nine reactor
 *        message types of `consensus/reactor.go:1536-1821`, in C.
 *
 * ═══ STATUS: LIVE ═══════════════════════════════════════════════════════
 * Wave R2-B of the cometbft → C consensus port. Reached on every
 * version-3 node since THE LIVE FLIP (4a43e3a96, v0.19.61): the consensus
 * reactor decodes every received message through it (cmt_conr.c:781, in
 * cmt_conr_receive), and the consensus WAL validates every message it
 * decodes through it (nodus/src/witness/nodus_witness_cmt_wal.c:631, in
 * wal_decode).
 * ════════════════════════════════════════════════════════════════════════
 *
 * This file is the KODEK half of the consensus package: the conversion
 * between the reactor's Go message types and the proto3 messages cmt_pb
 * puts on the wire. `MsgToProto` / `MsgFromProto` are the peer wire;
 * `WALToProto` / `WALFromProto` (cmt_wal.h) are the crash-recovery record,
 * and they call these.
 *
 * ── WHAT IS HERE AND WHAT IS NOT ───────────────────────────────────────
 * HERE: the nine message STRUCTS (fields only), the two conversions
 * `cmt_msg_to_proto` (msgs.go:21-118) and `cmt_msg_from_proto`
 * (msgs.go:121-237), and — since wave R3 W1.7 — the `pb.ValidateBasic()`
 * gate of msgs.go:232-234 with its nine per-message bodies
 * (reactor.go:1545, :1605, :1646, :1671, :1705, :1731, :1751, :1783,
 * :1816). They were the reactor's through W1; they are here because the
 * WAL REPLAY path (cmt_cs.c, replay.go:147 → wal.go:410 →
 * msgs.go:232-234) must run the same gate and the consensus core must not
 * include the reactor (atlas-dec-b02c8de1f52854b20dbfd64f6c987b34, item
 * 4). Bodies and citations are unchanged by the move.
 *
 * NOT HERE — `NewRoundStepMessage.ValidateHeight` (reactor.go:1569). It
 * is not part of the msgs.go gate: `Receive` runs it on its own at :264,
 * against the chain's initial height, and it stays in cmt_conr.{h,c}.
 *
 * ⚠ CONSEQUENCE, AND IT IS NOT A DETAIL: `MsgFromProto` ENDS in
 * `pb.ValidateBasic()` (msgs.go:232-234) and returns its error. This
 * port's `cmt_msg_from_proto` stops one step short of that line and
 * therefore accepts messages the reference would refuse — a negative
 * height, an invalid Step, an empty ProposalPOL bit array, a malformed
 * BlockID. EVERY CALLER MUST RUN `cmt_msg_validate_basic` BEFORE ACTING
 * ON ONE. The same gap reaches `cmt_wal_from_proto`, whose MsgInfo branch
 * (msgs.go:316) goes through this function. The two callers that exist
 * today both meet the obligation: `cmt_conr_receive` at cmt_conr.c (:243)
 * and `cmt_cs_read_replay_message` in cmt_cs.c (replay.go:82) — the
 * replay one was added by W1.7, and a failure there is WAL CORRUPTION,
 * so it is CMT_FAULT and not a refusal: D-15 rev 5 point (3)'s "corruption
 * = stop" class (atlas-dec-c0bfc534…, names digest/kind), EXTENDED to a
 * ValidateBasic failure by atlas-dec-b02c8de1… item 4; no repair path).
 *
 * ── THE STEP FIELD ─────────────────────────────────────────────────────
 * `NewRoundStepMessage.Step` is a `cstypes.RoundStepType`, which is a
 * `uint8` (consensus/types/round_state.go:16). It is carried here as a
 * `uint8_t` and its named constants are NOT defined: round_state.go is
 * wave R2-C's file, and inventing the enum here would put two definitions
 * of the same eight values in the tree. On the wire the field is a
 * `uint32` (consensus/types.proto:15), and the narrowing back to uint8 is
 * the reference's own `cmtmath.SafeConvertUint8` at msgs.go:129, ported as
 * `cmt_safe_convert_uint8`.
 *
 * ── SUBSTITUTIONS ──────────────────────────────────────────────────────
 * Only the approved ones (umbrella rev 3): 64-byte hashes, ML-DSA-87
 * sizes, a 32-byte address, a 32-byte chain id, and Go's implicit bounds
 * checks written out. Go panics become CMT_REJECT where a peer's bytes can
 * reach them and CMT_FAULT where they guard this node's own consistency;
 * each site says which.
 *
 * ── DETERMINISM ────────────────────────────────────────────────────────
 * Every function is a pure function of its arguments. No clock, no
 * allocation, no global state, no iteration over anything unordered.
 *
 * Reference @v0.38.26 (SHA-256 verified before use):
 *   consensus/msgs.go     347 lines
 *                         7acb318c8910da0c0f4d874b9bd6bb4fdc7212736919939fc933dd405b8e4ada
 *   consensus/reactor.go 1841 lines
 *                         8001066f922198a75be28ccd5b0fa069fe0e9644b0196284102e3332b79e6ff0
 *                         (only :1512-1834, the message definitions)
 *   consensus/state.go   2646 lines
 *                         ac2f65f60cdcfe971aba9c34322b03c031460382ec361e8d18023876d1a3e772
 *                         (only :45-59, msgInfo and timeoutInfo)
 *   proto/tendermint/consensus/types.proto, message.go — see cmt_pb.h.
 * Governing records: umbrella rev 3 (atlas-dec-d5e766defde138eb6dd02e5b81e735a8),
 * K-1 rev 2 (atlas-dec-3ba8153088b0d60c63083028023b61be),
 * INVARIANT (atlas-dec-7495d3372e004b24b4f6cc7bff5caf07),
 * D-16 rev 4 (atlas-dec-0c86593601db977cd5af648b78910004).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef SHARED_DNAC_CMT_MSGS_H
#define SHARED_DNAC_CMT_MSGS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "cmt_pb.h"
#include "cmt_bits.h"
#include "cmt_block.h"       /* cmt_block_id_t                          */
#include "cmt_part_set.h"    /* cmt_part_t, cmt_part_set_header_t       */
#include "cmt_proposal.h"    /* cmt_proposal_t                          */
#include "cmt_vote.h"        /* cmt_vote_t                              */

#ifdef __cplusplus
extern "C" {
#endif

/* ══ the nine reactor messages ════════════════════════════════════════ */

/** cometbft@v0.38.26 consensus/reactor.go:1536-1542 —
 *  `type NewRoundStepMessage struct`. */
typedef struct {
    int64_t height;                   /* reactor.go:1537 */
    int32_t round;                    /* :1538           */
    uint8_t step;                     /* :1539 RoundStepType (uint8) */
    int64_t seconds_since_start_time; /* :1540           */
    int32_t last_commit_round;        /* :1541           */
} cmt_new_round_step_msg_t;

/**
 * cometbft@v0.38.26 consensus/reactor.go:1596-1602 —
 * `type NewValidBlockMessage struct`.
 *
 * `BlockParts` is a `*bits.BitArray` (:1600); `has_block_parts` is that
 * pointer's presence.
 */
typedef struct {
    int64_t               height;                /* :1597 */
    int32_t               round;                 /* :1598 */
    cmt_part_set_header_t block_part_set_header; /* :1599 */
    bool                  has_block_parts;       /* :1600 pointer */
    cmt_bit_array_t       block_parts;
    bool                  is_commit;             /* :1601 */
} cmt_new_valid_block_msg_t;

/**
 * cometbft@v0.38.26 consensus/reactor.go:1641-1643 —
 * `type ProposalMessage struct`.
 *
 * The Go field is a `*types.Proposal`. It is held BY VALUE here, as wave
 * R1-C held `State.Proposer` by value (R1C-6,
 * atlas-dec-9285f4a5c9679f00a4d042a15acf45e4): the reference's own code
 * dereferences it unconditionally at msgs.go:49 and reactor.go:1647, so a
 * nil pointer is a panic there and not a state this type can be in.
 */
typedef struct {
    cmt_proposal_t proposal;   /* :1642 */
} cmt_proposal_msg_t;

/**
 * cometbft@v0.38.26 consensus/reactor.go:1664-1668 —
 * `type ProposalPOLMessage struct`. `ProposalPOL` is a `*bits.BitArray`.
 */
typedef struct {
    int64_t         height;              /* :1665 */
    int32_t         proposal_pol_round;  /* :1666 */
    bool            has_proposal_pol;    /* :1667 pointer */
    cmt_bit_array_t proposal_pol;
} cmt_proposal_pol_msg_t;

/** cometbft@v0.38.26 consensus/reactor.go:1698-1702 —
 *  `type BlockPartMessage struct`. `Part` is a `*types.Part`, held by
 *  value for the same reason `ProposalMessage.Proposal` is. */
typedef struct {
    int64_t    height;   /* :1699 */
    int32_t    round;    /* :1700 */
    cmt_part_t part;     /* :1701 */
} cmt_block_part_msg_t;

/**
 * cometbft@v0.38.26 consensus/reactor.go:1726-1728 —
 * `type VoteMessage struct`. `Vote` is a `*types.Vote` and its nil IS
 * reachable: `Vote.ToProto()` returns nil for a nil receiver
 * (types/vote.go:378-380) and msgs.go:74-77 stores that nil in a POINTER
 * proto field, which is then simply omitted. `has_vote` is that pointer.
 */
typedef struct {
    bool       has_vote;   /* :1727 pointer */
    cmt_vote_t vote;
} cmt_vote_msg_t;

/** cometbft@v0.38.26 consensus/reactor.go:1743-1748 —
 *  `type HasVoteMessage struct`. */
typedef struct {
    int64_t height;   /* :1744 */
    int32_t round;    /* :1745 */
    int32_t type;     /* :1746 cmtproto.SignedMsgType */
    int32_t index;    /* :1747 */
} cmt_has_vote_msg_t;

/** cometbft@v0.38.26 consensus/reactor.go:1775-1780 —
 *  `type VoteSetMaj23Message struct`. */
typedef struct {
    int64_t          height;    /* :1776 */
    int32_t          round;     /* :1777 */
    int32_t          type;      /* :1778 */
    cmt_block_id_t   block_id;  /* :1779 */
} cmt_vote_set_maj23_msg_t;

/** cometbft@v0.38.26 consensus/reactor.go:1807-1813 —
 *  `type VoteSetBitsMessage struct`. `Votes` is a `*bits.BitArray`. */
typedef struct {
    int64_t         height;     /* :1808 */
    int32_t         round;      /* :1809 */
    int32_t         type;       /* :1810 */
    cmt_block_id_t  block_id;   /* :1811 */
    bool            has_votes;  /* :1812 pointer */
    cmt_bit_array_t votes;
} cmt_vote_set_bits_msg_t;

/**
 * cometbft@v0.38.26 consensus/reactor.go:1516-1518 — `type Message
 * interface`, as a tagged union.
 *
 * THE TAG IS THE ONEOF FIELD NUMBER. `cmt_pb_cons_msg_kind_t` already
 * names the nine branches of consensus/types.proto's `Message`, and
 * MsgToProto / MsgFromProto are a bijection between the Go types and those
 * branches (msgs.go:27-115 against :127-230), so a second enum would be
 * two names for one thing. CMT_PB_CONS_MSG_NONE is the reference's nil
 * interface value, which `MsgToProto` refuses at :22-24.
 *
 * ⚠ LARGE — the vote branch alone carries two 4627-byte signatures and the
 * block-part branch a 100-aunt proof. Heap-allocate it; never a stack
 * local in a deep call.
 */
typedef cmt_pb_cons_msg_kind_t cmt_msg_kind_t;

typedef struct {
    cmt_msg_kind_t kind;
    union {
        cmt_new_round_step_msg_t  new_round_step;   /* 1 */
        cmt_new_valid_block_msg_t new_valid_block;  /* 2 */
        cmt_proposal_msg_t        proposal;         /* 3 */
        cmt_proposal_pol_msg_t    proposal_pol;     /* 4 */
        cmt_block_part_msg_t      block_part;       /* 5 */
        cmt_vote_msg_t            vote;             /* 6 */
        cmt_has_vote_msg_t        has_vote;         /* 7 */
        cmt_vote_set_maj23_msg_t  vote_set_maj23;   /* 8 */
        cmt_vote_set_bits_msg_t   vote_set_bits;    /* 9 */
    } u;
} cmt_msg_t;

/* ══ the two WAL payload types that are declared with the state ═══════ */

/**
 * cometbft@v0.38.26 consensus/state.go:48-51 — `type msgInfo struct`.
 *
 * WHY IT LIVES HERE and not in cmt_wal.h: state.go declares `msgInfo` and
 * `timeoutInfo` together at :47-58, one block, and `msgInfo.Msg` is the
 * `Message` interface this file defines. Splitting the pair would put two
 * halves of one Go declaration in two headers and would make cmt_wal.h
 * include this one anyway.
 *
 * PEER ID SUBSTITUTION (port map REV 3.4 item 7, deviation register R2-2):
 * the reference's `p2p.ID` is a hex string; a DNA peer identity is the
 * 32-byte witness id. `peer_id_len` is 0 for the node's OWN messages,
 * which is the reference's `PeerID: ""` (state.go:839), and 32 otherwise.
 * Nothing between those two lengths is accepted anywhere.
 *
 * OWNERSHIP OF THE ONE VARIABLE-LENGTH PAYLOAD (package C2e, register
 * R3-A-5): `msg.u.block_part.part.bytes` or `msg.u.vote.vote.extension`
 * — whichever `msg.kind` carries — is a `cmt_pb_bytes_t` DESCRIPTOR, not
 * storage; the struct itself gains no new field for it. `cs_q_push`
 * (cmt_cs.c) is the ONE place a `cmt_msg_info_t` is queued, and it now
 * allocates the queue element with the payload's bytes copied into the
 * SAME allocation, right after the struct (`mem_tx_new`'s idiom,
 * cmt_mem.c:240-262), and repoints the descriptor there before returning
 * — so a queued element OWNS its one payload and frees it with itself. A
 * `cmt_msg_info_t` built OUTSIDE `cs_q_push` (a stack/heap temporary at a
 * call site, or the WAL replay's reused scratch in
 * `cmt_cs_read_replay_message`) carries NO such ownership — its
 * descriptor points wherever its caller's did, valid only as long as
 * that caller's own storage is, exactly as before this package.
 */
typedef struct {
    cmt_msg_t msg;                              /* state.go:49 */
    uint8_t   peer_id[CMT_PB_PEER_ID_MAX];      /* :50         */
    size_t    peer_id_len;
} cmt_msg_info_t;

/**
 * cometbft@v0.38.26 consensus/state.go:54-59 — `type timeoutInfo struct`.
 * `Duration` is a `time.Duration`, i.e. a NANOSECOND count; `Step` is a
 * `cstypes.RoundStepType` (uint8).
 */
typedef struct {
    int64_t duration;   /* state.go:55, nanoseconds */
    int64_t height;     /* :56                      */
    int32_t round;      /* :57                      */
    uint8_t step;       /* :58 RoundStepType        */
} cmt_timeout_info_t;

/* ══ msgs.go ══════════════════════════════════════════════════════════ */

/**
 * cometbft@v0.38.26 consensus/msgs.go:21-118 — `MsgToProto()`.
 *
 * The nine cases in the reference's order. The `default` of :113-114
 * ("message not recognized") is CMT_REJECT, and so is the nil message of
 * :22-24.
 *
 * TWO SITES WHERE THE REFERENCE NIL-DEREFERENCES, both named here because
 * a literal translation must decide something:
 *   · :59 `ProposalPol: *pbBits` — `BitArray.ToProto()` returns nil for a
 *     nil array OR one with no words (libs/bits/bit_array.go:481-483), and
 *     the reference dereferences it with no check. This port returns
 *     CMT_FAULT there: a ProposalPOL is built from THIS node's own vote
 *     set, so an empty one is a local inconsistency, not a peer's bytes.
 *     (The reference's own ValidateBasic refuses it too, reactor.go:1681.)
 *   · :107-109 VoteSetBits guards the same call and leaves a ZERO BitArray
 *     when it is nil — which is still emitted, because field 5 is
 *     `(nullable) = false`. Ported exactly, with no FAULT.
 *
 * @param msg the message; `kind` outside 1-9 is the unrecognised case.
 * @param out receives the wire message; its branch is initialised here.
 * @return CMT_OK, CMT_REJECT (:22-24, :113-114, or a field that will not
 *         convert), CMT_FAULT (NULL, or the :59 site above).
 */
int cmt_msg_to_proto(const cmt_msg_t *msg, cmt_pb_cons_message_t *out);

/**
 * cometbft@v0.38.26 consensus/msgs.go:121-237 — `MsgFromProto()`.
 *
 * The nine cases in the reference's order, each with the conversion the
 * reference performs — `SafeConvertUint8` on Step (:129-133),
 * `PartSetHeaderFromProto` (:142), `BitArray.FromProto` (:148, :168,
 * :219), `ProposalFromProto` (:158), `PartFromProto` (:175),
 * `VoteFromProto` (:187) and `BlockIDFromProto` (:203, :214), several of
 * which validate on their own account.
 *
 * ⚠ STOPS SHORT OF :232-234 — see the file header. ValidateBasic is R3's.
 *
 * @param p the wire message; `sum` of NONE is the reference's nil
 *        (:122-124) and any other unknown branch its default (:228-229).
 * @return CMT_OK, CMT_REJECT, CMT_FAULT on NULL.
 */
int cmt_msg_from_proto(const cmt_pb_cons_message_t *p, cmt_msg_t *out);

/* ══ the ValidateBasic gate (msgs.go:232-234; reactor.go:1545-1834) ═══
 * Moved here from cmt_conr.{h,c} by wave R3 W1.7, bodies unchanged — see
 * the file header for why. */

/**
 * cometbft@v0.38.26 consensus/msgs.go:232-234 — the `pb.ValidateBasic()`
 * every decoded message passes in `MsgFromProto`, dispatched over the
 * nine `Message` implementations (reactor.go:1516-1518) to the nine
 * functions below. `kind` NONE or unknown is the `default` of
 * msgs.go:228-229 ("message not recognized").
 * @return CMT_OK, CMT_REJECT (the reference's error), CMT_FAULT on NULL.
 */
int cmt_msg_validate_basic(const cmt_msg_t *msg);

/** cometbft@v0.38.26 consensus/reactor.go:1545-1566 —
 *  `NewRoundStepMessage.ValidateBasic()`. Negative Height, negative
 *  Round, an invalid Step (`cmt_round_step_is_valid`) and a
 *  LastCommitRound below -1 refuse; "NOTE: SecondsSinceStartTime may be
 *  negative". */
int cmt_new_round_step_msg_validate_basic(const cmt_new_round_step_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1605-1630 —
 *  `NewValidBlockMessage.ValidateBasic()`: negative Height or Round, a
 *  bad PartSetHeader (`cmt_psh_validate_basic`), an empty bit array
 *  (nil counts), a bit array whose Size differs from the header's Total,
 *  or one wider than MaxBlockPartsCount (CMT_MAX_BLOCK_PARTS_COUNT —
 *  the PART-SET bound, which is NOT the bit array's capacity). */
int cmt_new_valid_block_msg_validate_basic(const cmt_new_valid_block_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1646-1648 —
 *  `ProposalMessage.ValidateBasic()`: `cmt_proposal_validate_basic`. */
int cmt_proposal_msg_validate_basic(const cmt_proposal_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1671-1688 —
 *  `ProposalPOLMessage.ValidateBasic()`: negative Height or
 *  ProposalPOLRound, an empty bit array, one wider than MaxVotesCount
 *  (CMT_MAX_VOTES_COUNT). */
int cmt_proposal_pol_msg_validate_basic(const cmt_proposal_pol_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1705-1716 —
 *  `BlockPartMessage.ValidateBasic()`: negative Height or Round, then
 *  `cmt_part_validate_basic`. */
int cmt_block_part_msg_validate_basic(const cmt_block_part_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1731-1733 —
 *  `VoteMessage.ValidateBasic()`: `cmt_vote_validate_basic`. A message
 *  with NO vote (`has_vote` false — msgs.go:187 can produce one from a
 *  wire message whose field 1 is absent, see the VoteMessage struct
 *  above) is where the reference dereferences nil at types/vote.go:282
 *  and panics; PEER-REACHABLE → CMT_REJECT. */
int cmt_vote_msg_validate_basic(const cmt_vote_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1751-1765 —
 *  `HasVoteMessage.ValidateBasic()`: negative Height, Round or Index,
 *  or a Type that is not a vote type. */
int cmt_has_vote_msg_validate_basic(const cmt_has_vote_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1783-1797 —
 *  `VoteSetMaj23Message.ValidateBasic()`: negative Height or Round, a
 *  Type that is not a vote type, a BlockID that fails
 *  `cmt_block_id_validate_basic`. */
int cmt_vote_set_maj23_msg_validate_basic(const cmt_vote_set_maj23_msg_t *m);

/** cometbft@v0.38.26 consensus/reactor.go:1816-1834 —
 *  `VoteSetBitsMessage.ValidateBasic()`: negative Height, a Type that is
 *  not a vote type, a bad BlockID, a bit array wider than MaxVotesCount.
 *  "NOTE: Votes.Size() can be zero if the node does not have any" — and
 *  Round is NOT checked, exactly as the reference does not. */
int cmt_vote_set_bits_msg_validate_basic(const cmt_vote_set_bits_msg_t *m);

#ifdef __cplusplus
}
#endif

#endif /* SHARED_DNAC_CMT_MSGS_H */
