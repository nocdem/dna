/**
 * @file shared/dnac/cmt_evidence.c
 * @brief cometbft @v0.38.26 `types/evidence.go` in C — see cmt_evidence.h
 *        for the contract, the substitutions and the taşınmadı list.
 *
 * NOTHING HERE READS A CLOCK, DRAWS RANDOMNESS OR ITERATES A MAP. The only
 * allocations are transient marshal buffers, freed on every path
 * (deviation register R1B-11).
 *
 * Copyright (c) 2026 nocdem
 * SPDX-License-Identifier: Apache-2.0
 */

#include "dnac/cmt_evidence.h"
#include "dnac/cmt_pb_wire.h"   /* pb_w_t, r_tag, r_ld, pb_skip */

#include <stdlib.h>
#include <string.h>

/* ══════════════════════════════════════════════════════════════════════
 * Size bounds.
 *
 * REPRODUCED from cmt_block.c:116-144, where the same two helpers are
 * file-static and are still needed there by `cmt_evidence_data_byte_size`
 * (block.go:1394-1404), which bounds the WRAPPED list rather than a bare
 * item. Keeping one copy would mean either exporting a block-private
 * helper or moving ByteSize, neither of which is this wave's scope; the
 * duplication is recorded in the wave report with a recommendation to
 * consolidate at integration.
 *
 * Every "11" below is one protobuf tag byte plus a ten-byte varint, the
 * widest a field header and a 64-bit value can be.
 * ══════════════════════════════════════════════════════════════════════ */

/** Widest marshal of one `cmt_pb_vote_t` (types.proto Vote, ten fields). */
static size_t vote_bound(const cmt_pb_vote_t *v)
{
    size_t n = 0;

    n += 11u;                                            /* 1 type      */
    n += 11u;                                            /* 2 height    */
    n += 11u;                                            /* 3 round     */
    n += 11u + (size_t)CMT_BLOCK_ID_MAX_BYTES;           /* 4 block_id  */
    n += 11u + 17u;                                      /* 5 timestamp */
    n += 11u + (size_t)CMT_PB_ADDRESS_MAX;               /* 6 address   */
    n += 11u;                                            /* 7 index     */
    n += 11u + (size_t)CMT_PB_SIG_MAX;                   /* 8 signature */
    n += 11u + v->extension.len;                         /* 9 extension */
    n += 11u + (size_t)CMT_PB_SIG_MAX;                   /* 10 ext sig  */
    return n;
}

/* Widest marshal of a bare DuplicateVoteEvidence (evidence.proto:19-25). */
size_t cmt_dve_upper_bound(const cmt_duplicate_vote_evidence_t *d)
{
    size_t n = 0;

    if (d == NULL) {
        return 0u;
    }
    n += 11u + vote_bound(&d->vote_a);                   /* 1 vote_a    */
    n += 11u + vote_bound(&d->vote_b);                   /* 2 vote_b    */
    n += 11u;                                            /* 3 total pow */
    n += 11u;                                            /* 4 val power */
    n += 11u + 17u;                                      /* 5 timestamp */
    return n;
}

/* ══════════════════════════════════════════════════════════════════════
 * Go's `strings.Compare` over the bytes of two BlockID keys.
 *
 * `strings.Compare(a, b)` orders by content and then by length: it walks
 * the shorter length and, if every byte matches, the SHORTER string sorts
 * first. Reproduced with a memcmp over the shorter length followed by a
 * length comparison — the same construction
 * `cmt_validator_compare_proposer_priority` uses for `bytes.Compare`
 * (cmt_validator_set.h:370-372). A BlockID key CAN differ in length: the
 * hash half may be empty (block.go:1493, a POL BlockID has none).
 *
 * @return <0, 0 or >0 like the reference's.
 * ══════════════════════════════════════════════════════════════════════ */
static int key_compare(const uint8_t *a, size_t alen,
                       const uint8_t *b, size_t blen)
{
    size_t n = (alen < blen) ? alen : blen;
    int    c;

    if (n != 0u) {
        c = memcmp(a, b, n);
        if (c != 0) {
            return c;
        }
    }
    if (alen < blen) {
        return -1;
    }
    if (alen > blen) {
        return 1;
    }
    return 0;
}

/* ══ DuplicateVoteEvidence ════════════════════════════════════════════ */

/* cometbft@v0.38.26 types/evidence.go:95-103 —
 * (dve *DuplicateVoteEvidence) Bytes(). ToProto then Marshal, of the BARE
 * message; see cmt_evidence.h. */
int cmt_dve_bytes(const cmt_duplicate_vote_evidence_t *dve,
                  uint8_t *out, size_t cap, size_t *out_len)
{
    cmt_pb_duplicate_vote_evidence_t pbe;
    int                              rc;

    if (dve == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    rc = cmt_dve_to_proto(dve, &pbe);                            /* :96  */
    if (rc != CMT_OK) {
        return rc;
    }
    /* :97-100 — the reference panics on a marshal failure. */
    return cmt_pb_duplicate_vote_evidence_marshal(&pbe, out, cap, out_len);
}

/* cometbft@v0.38.26 types/evidence.go:106-108 —
 * (dve *DuplicateVoteEvidence) Hash() = tmhash.Sum(dve.Bytes()).
 * FLAT, not Merkle. */
int cmt_dve_hash(const cmt_duplicate_vote_evidence_t *dve,
                 uint8_t out[CMT_TMHASH_SIZE])
{
    uint8_t *buf;
    size_t   bound;
    size_t   len;
    int      rc;

    if (dve == NULL || out == NULL) {
        return CMT_FAULT;
    }
    bound = cmt_dve_upper_bound(dve);
    buf   = (uint8_t *)malloc(bound);
    if (buf == NULL) {
        return CMT_FAULT;                                /* R1B-11       */
    }
    rc = cmt_dve_bytes(dve, buf, bound, &len);                   /* :107 */
    if (rc == CMT_OK) {
        rc = cmt_tmhash_sum(buf, len, out);                      /* :107 */
    }
    free(buf);
    return rc;
}

/* cometbft@v0.38.26 types/evidence.go:111-113 —
 * (dve *DuplicateVoteEvidence) Height() = dve.VoteA.Height. */
int cmt_dve_height(const cmt_duplicate_vote_evidence_t *dve, int64_t *out)
{
    if (dve == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (!dve->has_vote_a) {
        /* The reference dereferences a nil *Vote here and panics. A NULL
         * dereference is not a verdict about the input (R1B-10). */
        return CMT_FAULT;
    }
    *out = dve->vote_a.height;                                   /* :112 */
    return CMT_OK;
}

/* cometbft@v0.38.26 types/evidence.go:121-123 —
 * (dve *DuplicateVoteEvidence) Time(). The EVIDENCE's Timestamp. */
int cmt_dve_time(const cmt_duplicate_vote_evidence_t *dve, cmt_time_t *out)
{
    if (dve == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *out = dve->timestamp;                                       /* :122 */
    return CMT_OK;
}

/* cometbft@v0.38.26 types/evidence.go:126-145 —
 * (dve *DuplicateVoteEvidence) ValidateBasic() */
int cmt_dve_validate_basic(const cmt_duplicate_vote_evidence_t *dve)
{
    uint8_t ka[CMT_BLOCK_ID_MAX_BYTES];
    uint8_t kb[CMT_BLOCK_ID_MAX_BYTES];
    size_t  ka_len;
    size_t  kb_len;
    int     rc;

    if (dve == NULL) {
        return CMT_FAULT;               /* :127-129 is an error; R1B-10 */
    }
    if (!dve->has_vote_a || !dve->has_vote_b) {
        return CMT_REJECT;                                    /* :131-133 */
    }
    rc = cmt_vote_validate_basic(&dve->vote_a);               /* :134-136 */
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_vote_validate_basic(&dve->vote_b);               /* :137-139 */
    if (rc != CMT_OK) {
        return rc;
    }
    /* :140-143 — "Enforce Votes are lexicographically sorted on blockID".
     * `>= 0` refuses the wrong order AND an equal pair, which is not a
     * conflict at all. See cmt_evidence.h. */
    rc = cmt_block_id_key(&dve->vote_a.block_id, ka, sizeof(ka), &ka_len);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_block_id_key(&dve->vote_b.block_id, kb, sizeof(kb), &kb_len);
    if (rc != CMT_OK) {
        return rc;
    }
    if (key_compare(ka, ka_len, kb, kb_len) >= 0) {
        return CMT_REJECT;              /* :142 "invalid order"          */
    }
    return CMT_OK;                                                /* :144 */
}

/* cometbft@v0.38.26 types/evidence.go:148-159 —
 * (dve *DuplicateVoteEvidence) ToProto(). The identity. */
int cmt_dve_to_proto(const cmt_duplicate_vote_evidence_t *dve,
                     cmt_pb_duplicate_vote_evidence_t *out)
{
    if (dve == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *out = *dve;                                              /* :151-157 */
    return CMT_OK;
}

/* cometbft@v0.38.26 types/evidence.go:162-200 —
 * DuplicateVoteEvidenceFromProto() */
int cmt_dve_from_proto(const cmt_pb_duplicate_vote_evidence_t *pb,
                       cmt_duplicate_vote_evidence_t *out)
{
    cmt_duplicate_vote_evidence_t tmp;
    int                           rc;

    if (pb == NULL || out == NULL) {
        return CMT_FAULT;               /* :163-165 is an error; R1B-10 */
    }
    memset(&tmp, 0, sizeof(tmp));
    tmp.has_vote_a = pb->has_vote_a;
    tmp.has_vote_b = pb->has_vote_b;

    if (pb->has_vote_a) {                                     /* :168-177 */
        rc = cmt_vote_from_proto(&pb->vote_a, &tmp.vote_a);       /* :170 */
        if (rc != CMT_OK) {
            return rc;
        }
        rc = cmt_vote_validate_basic(&tmp.vote_a);               /* :174 */
        if (rc != CMT_OK) {
            return rc;
        }
    }
    if (pb->has_vote_b) {                                     /* :180-189 */
        rc = cmt_vote_from_proto(&pb->vote_b, &tmp.vote_b);       /* :182 */
        if (rc != CMT_OK) {
            return rc;
        }
        rc = cmt_vote_validate_basic(&tmp.vote_b);               /* :186 */
        if (rc != CMT_OK) {
            return rc;
        }
    }
    tmp.total_voting_power = pb->total_voting_power;             /* :194 */
    tmp.validator_power    = pb->validator_power;                /* :195 */
    tmp.timestamp          = pb->timestamp;                      /* :196 */

    /* :199 — the whole is ValidateBasic'd, and THAT is where an absent
     * vote and a wrongly ordered pair are refused. */
    rc = cmt_dve_validate_basic(&tmp);
    if (rc != CMT_OK) {
        return rc;
    }
    *out = tmp;
    return CMT_OK;
}

/* ══ the Evidence wrapper ═════════════════════════════════════════════ */

/* cometbft@v0.38.26 types/evidence.go:498-526 — EvidenceToProto(),
 * DuplicateVoteEvidence branch (:504-510). */
int cmt_evidence_to_proto(const cmt_duplicate_vote_evidence_t *dve,
                          cmt_pb_evidence_t *out)
{
    int rc;

    if (dve == NULL || out == NULL) {
        return CMT_FAULT;               /* :499-501 is an error; R1B-10 */
    }
    memset(out, 0, sizeof(*out));
    rc = cmt_dve_to_proto(dve, &out->duplicate_vote_evidence);   /* :505 */
    if (rc != CMT_OK) {
        return rc;
    }
    out->has_duplicate_vote_evidence = true;                  /* :506-510 */
    return CMT_OK;
}

/* cometbft@v0.38.26 types/evidence.go:530-543 — EvidenceFromProto(),
 * DuplicateVoteEvidence branch (:536-537). */
int cmt_evidence_from_proto(const cmt_pb_evidence_t *ev,
                            cmt_duplicate_vote_evidence_t *out)
{
    if (ev == NULL || out == NULL) {
        return CMT_FAULT;               /* :531-533 is an error; R1B-10 */
    }
    if (!ev->has_duplicate_vote_evidence) {
        /* :540-541 "evidence is not recognized" — either no oneof arm was
         * set, or the decoder met branch 2, which cmt_pb refuses outright
         * (cmt_pb.h:379-397). */
        return CMT_REJECT;
    }
    return cmt_dve_from_proto(&ev->duplicate_vote_evidence, out);/* :537 */
}

/* ══ EvidenceList ═════════════════════════════════════════════════════ */

/* cometbft@v0.38.26 types/evidence.go:453-464 — (evl EvidenceList) Hash().
 * The Merkle root over each item's BARE marshal. THE HEADER'S EvidenceHash
 * (D-19 rev 6 item 8). */
int cmt_evidence_list_hash(const cmt_pb_evidence_t *items, size_t n,
                           uint8_t out[CMT_TMHASH_SIZE])
{
    cmt_merkle_item_t *leaves = NULL;
    uint8_t          **bufs   = NULL;
    size_t             i;
    int                rc = CMT_OK;

    if (out == NULL) {
        return CMT_FAULT;
    }
    if (n != 0u) {
        if (items == NULL) {
            return CMT_FAULT;
        }
        /* :457 — the reference's `make([][]byte, len(evl))`. Transient,
         * freed on every path below (R1B-11). */
        leaves = (cmt_merkle_item_t *)calloc(n, sizeof(*leaves));
        bufs   = (uint8_t **)calloc(n, sizeof(*bufs));
        if (leaves == NULL || bufs == NULL) {
            free(leaves);
            free(bufs);
            return CMT_FAULT;
        }
    }
    for (i = 0; i < n; i++) {                                 /* :458-462 */
        const cmt_pb_evidence_t *ev = &items[i];
        size_t                   bound;
        size_t                   len;

        bound = cmt_evidence_item_upper_bound(ev);
        if (bound == 0u) {
            rc = CMT_REJECT;   /* no branch set: "not recognized"        */
            break;
        }
        bufs[i] = (uint8_t *)malloc(bound);
        if (bufs[i] == NULL) {
            rc = CMT_FAULT;
            break;
        }
        /* :461 — the leaf is `Bytes()`, the BARE message. The reference's
         * own TODO at :459-460 is deliberately not acted on. */
        rc = cmt_evidence_item_bytes(ev, bufs[i], bound, &len);
        if (rc != CMT_OK) {
            break;
        }
        leaves[i].data = bufs[i];
        leaves[i].len  = len;
    }
    if (rc == CMT_OK) {
        rc = cmt_merkle_hash_from_byte_slices(leaves, n, out);    /* :463 */
    }
    for (i = 0; i < n; i++) {
        free(bufs != NULL ? bufs[i] : NULL);
    }
    free(leaves);
    free(bufs);
    return rc;
}

/* cometbft@v0.38.26 types/evidence.go:475-482 — (evl EvidenceList) Has() */
int cmt_evidence_list_has(const cmt_pb_evidence_t *items, size_t n,
                          const cmt_pb_evidence_t *ev, bool *out)
{
    uint8_t needle[CMT_TMHASH_SIZE];
    uint8_t hay[CMT_TMHASH_SIZE];
    size_t  i;
    int     rc;

    if (out == NULL || ev == NULL || (items == NULL && n != 0u)) {
        return CMT_FAULT;
    }
    *out = false;
    rc = cmt_evidence_item_hash(ev, needle);                      /* :477 */
    if (rc != CMT_OK) {
        return rc;
    }
    for (i = 0; i < n; i++) {                                  /* :476-481 */
        rc = cmt_evidence_item_hash(&items[i], hay);              /* :477 */
        if (rc != CMT_OK) {
            return rc;
        }
        if (memcmp(needle, hay, (size_t)CMT_TMHASH_SIZE) == 0) {
            *out = true;                                         /* :478 */
            return CMT_OK;
        }
    }
    return CMT_OK;                                               /* :481 */
}

/* ══ NewDuplicateVoteEvidence ═════════════════════════════════════════ */

/* cometbft@v0.38.26 types/evidence.go:50-78 */
int cmt_new_duplicate_vote_evidence(const cmt_vote_t *vote1,
                                    const cmt_vote_t *vote2,
                                    cmt_time_t block_time,
                                    cmt_validator_set_t *val_set,
                                    cmt_duplicate_vote_evidence_t *out)
{
    const cmt_vote_t *va, *vb;
    cmt_validator_t   val;
    int32_t           idx = -1;
    uint8_t           k1[CMT_BLOCK_ID_MAX_BYTES];
    uint8_t           k2[CMT_BLOCK_ID_MAX_BYTES];
    size_t            k1_len, k2_len;
    int64_t           total;
    int               rc;

    if (out == NULL) {
        return CMT_FAULT;
    }
    if (vote1 == NULL || vote2 == NULL || val_set == NULL) {
        return CMT_REJECT;                                   /* :55-60 */
    }
    rc = cmt_validator_set_get_by_address(val_set, vote1->validator_address,
                                          vote1->validator_address_len,
                                          &idx, &val);           /* :61 */
    if (rc != CMT_OK) {
        return rc;
    }
    if (idx == -1) {
        return CMT_REJECT;                                   /* :62-64 */
    }
    rc = cmt_block_id_key(&vote1->block_id, k1, sizeof(k1), &k1_len);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_block_id_key(&vote2->block_id, k2, sizeof(k2), &k2_len);
    if (rc != CMT_OK) {
        return rc;
    }
    if (key_compare(k1, k1_len, k2, k2_len) < 0) {           /* :66-71 */
        va = vote1;
        vb = vote2;
    } else {
        va = vote2;
        vb = vote1;
    }
    rc = cmt_validator_set_total_voting_power(val_set, &total);  /* :74 */
    if (rc != CMT_OK) {
        return rc;
    }
    memset(out, 0, sizeof(*out));
    out->has_vote_a         = true;
    out->vote_a             = *va;
    out->has_vote_b         = true;
    out->vote_b             = *vb;
    out->total_voting_power = total;
    out->validator_power    = val.voting_power;              /* :75 */
    out->timestamp          = block_time;                    /* :76 */
    return CMT_OK;
}

/* ══ LightClientAttackEvidence ════════════════════════════════════════ */

#define LCA_PUBKEY_PB_MAX ((size_t)CMT_PB_PUBKEY_LEN + 160u)

/* encoding/binary PutVarint — the zigzag signed varint. */
static size_t put_varint(int64_t x, uint8_t out[10])
{
    uint64_t ux = (uint64_t)x << 1;
    size_t   n = 0;

    if (x < 0) {
        ux = ~ux;
    }
    while (ux >= 0x80u) {
        out[n++] = (uint8_t)((ux & 0x7Fu) | 0x80u);
        ux >>= 7;
    }
    out[n++] = (uint8_t)ux;
    return n;
}

void cmt_lca_release(cmt_lca_evidence_t *l)
{
    if (l == NULL) {
        return;
    }
    cmt_light_block_buf_free(l->conflicting_block);
    free(l->byzantine_validators);
    memset(l, 0, sizeof(*l));
}

/* cometbft@v0.38.26 types/evidence.go:348-379 */
int cmt_lca_validate_basic(const cmt_lca_evidence_t *l)
{
    const cmt_light_block_t *lb;
    const cmt_header_t      *h;

    if (l == NULL) {
        return CMT_FAULT;
    }
    if (l->conflicting_block == NULL) {
        return CMT_REJECT;                                   /* :350-352 */
    }
    lb = &l->conflicting_block->lb;
    if (lb->signed_header == NULL) {
        return CMT_REJECT;                                   /* :355-357 */
    }
    h = lb->signed_header->header;
    if (h == NULL) {
        return CMT_REJECT;                                   /* :358-360 */
    }
    if (l->total_voting_power <= 0) {
        return CMT_REJECT;                                   /* :362-364 */
    }
    if (l->common_height <= 0) {
        return CMT_REJECT;                                   /* :366-368 */
    }
    if (l->common_height > h->height) {
        return CMT_REJECT;                                   /* :373-376 */
    }
    return cmt_light_block_validate_basic(lb, h->chain_id, h->chain_id_len,
                                          CMT_BLOCK_PROTOCOL);   /* :378 */
}

/* ── no repeated singular message field ────────────────────────────────
 * The reference's generated decoder MERGES a repeated singular message
 * field; this port's decoders REPLACE it (cmt_pb, cmt_light_block). A body
 * with such a repeat could decode to different evidence here than in the
 * reference, so it is REFUSED before any decoder runs: every singular
 * message field of the evidence, light block, signed header, header,
 * block id, commit, commit signature, validator set and validator may
 * occur at most once, and a known message field must have wire type 2.
 * Field numbers: evidence.proto:27-33, types.proto:27-41, :47-72, :106-120,
 * :156-164, validator.proto:21-32. */
enum { SC_LEAF = 0, SC_LCA, SC_LB, SC_SH, SC_HDR, SC_BID, SC_COMMIT, SC_CSIG,
       SC_VS, SC_VAL };
typedef struct { uint8_t field; uint8_t sub; uint8_t rep; } sc_field_t;

static const sc_field_t SC_T_LCA[]    = { {1, SC_LB, 0}, {3, SC_VAL, 1},
                                          {5, SC_LEAF, 0}, {0, 0, 0} };
static const sc_field_t SC_T_LB[]     = { {1, SC_SH, 0}, {2, SC_VS, 0}, {0, 0, 0} };
static const sc_field_t SC_T_SH[]     = { {1, SC_HDR, 0}, {2, SC_COMMIT, 0}, {0, 0, 0} };
static const sc_field_t SC_T_HDR[]    = { {1, SC_LEAF, 0}, {4, SC_LEAF, 0},
                                          {5, SC_BID, 0}, {0, 0, 0} };
static const sc_field_t SC_T_BID[]    = { {2, SC_LEAF, 0}, {0, 0, 0} };
static const sc_field_t SC_T_COMMIT[] = { {3, SC_BID, 0}, {4, SC_CSIG, 1}, {0, 0, 0} };
static const sc_field_t SC_T_CSIG[]   = { {3, SC_LEAF, 0}, {0, 0, 0} };
static const sc_field_t SC_T_VS[]     = { {1, SC_VAL, 1}, {2, SC_VAL, 0}, {0, 0, 0} };
static const sc_field_t SC_T_VAL[]    = { {2, SC_LEAF, 0}, {0, 0, 0} };

static int scan_singular(const uint8_t *in, size_t len, int msg)
{
    const sc_field_t *t;
    uint32_t          seen = 0;
    size_t            i = 0;

    switch (msg) {
    case SC_LCA:    t = SC_T_LCA; break;
    case SC_LB:     t = SC_T_LB; break;
    case SC_SH:     t = SC_T_SH; break;
    case SC_HDR:    t = SC_T_HDR; break;
    case SC_BID:    t = SC_T_BID; break;
    case SC_COMMIT: t = SC_T_COMMIT; break;
    case SC_CSIG:   t = SC_T_CSIG; break;
    case SC_VS:     t = SC_T_VS; break;
    case SC_VAL:    t = SC_T_VAL; break;
    default:        return CMT_OK;
    }
    while (i < len) {
        int32_t        fieldnum;
        uint32_t       wt;
        size_t         start = i, k;
        const uint8_t *p;
        size_t         n;

        if (r_tag(in, len, &i, &fieldnum, &wt) != CMT_OK) {
            return CMT_REJECT;
        }
        for (k = 0; t[k].field != 0u; k++) {
            if ((int32_t)t[k].field != fieldnum) {
                continue;
            }
            if (wt != 2u || r_ld(in, len, &i, &p, &n) != CMT_OK) {
                return CMT_REJECT;           /* wire type mismatch */
            }
            if (!t[k].rep) {
                if (seen & (1u << k)) {
                    return CMT_REJECT;       /* repeated singular message */
                }
                seen |= 1u << k;
            }
            if (scan_singular(p, n, t[k].sub) != CMT_OK) {
                return CMT_REJECT;
            }
            break;
        }
        if (t[k].field == 0u) {              /* not a message field here */
            i = start;
            if (pb_skip(in, len, &i) != CMT_OK) {
                return CMT_REJECT;
            }
        }
    }
    return CMT_OK;
}

/* cometbft@v0.38.26 types/evidence.go:381-421 (the decode of the body) */
int cmt_lca_decode(const uint8_t *in, size_t len, cmt_lca_evidence_t *out)
{
    size_t   i = 0;
    size_t   cap = 0;
    int      rc;

    if (out == NULL || (in == NULL && len != 0u)) {
        return CMT_FAULT;
    }
    if (scan_singular(in, len, SC_LCA) != CMT_OK) {
        memset(out, 0, sizeof(*out));
        return CMT_REJECT;
    }
    memset(out, 0, sizeof(*out));
    out->timestamp = CMT_TIME_ZERO;
    while (i < len) {
        int32_t        fieldnum;
        uint32_t       wt;
        size_t         start = i;
        const uint8_t *p;
        size_t         n;
        uint64_t       v;

        if (r_tag(in, len, &i, &fieldnum, &wt) != CMT_OK) {
            rc = CMT_REJECT;
            goto fail;
        }
        switch (fieldnum) {
        case 1:                                  /* conflicting_block */
            if (wt != 2u || r_ld(in, len, &i, &p, &n) != CMT_OK) {
                rc = CMT_REJECT;
                goto fail;
            }
            if (out->conflicting_block == NULL) {
                out->conflicting_block = cmt_light_block_buf_new();
                if (out->conflicting_block == NULL) {
                    rc = CMT_FAULT;
                    goto fail;
                }
            }
            /* a repeat of this singular message never reaches here:
             * scan_singular refuses it (the generated decoder would MERGE,
             * this port's decoders REPLACE) */
            rc = cmt_light_block_decode(p, n, CMT_BLOCK_PROTOCOL,
                                        out->conflicting_block);
            if (rc != CMT_OK) {
                goto fail;
            }
            break;
        case 2:                                  /* common_height */
        case 4:                                  /* total_voting_power */
            if (wt != 0u || cmt_pb_get_uvarint(in, len, &i, &v) != CMT_OK) {
                rc = CMT_REJECT;
                goto fail;
            }
            if (fieldnum == 2) {
                out->common_height = (int64_t)v;
            } else {
                out->total_voting_power = (int64_t)v;
            }
            break;
        case 3: {                                /* byzantine_validators */
            cmt_pb_validator_t pbv;

            if (wt != 2u || r_ld(in, len, &i, &p, &n) != CMT_OK) {
                rc = CMT_REJECT;
                goto fail;
            }
            if (out->n_byzantine >= (size_t)CMT_VALSET_MAX) {
                rc = CMT_REJECT;                 /* the port's capacity rule */
                goto fail;
            }
            if (out->n_byzantine == cap) {
                size_t          ncap = cap ? cap * 2u : 8u;
                cmt_validator_t *nv  = (cmt_validator_t *)realloc(
                    out->byzantine_validators, ncap * sizeof(*nv));

                if (nv == NULL) {
                    rc = CMT_FAULT;
                    goto fail;
                }
                out->byzantine_validators = nv;
                cap = ncap;
            }
            rc = cmt_pb_validator_unmarshal(p, n, &pbv);
            if (rc != CMT_OK) {
                goto fail;
            }
            rc = cmt_validator_from_proto(
                &pbv, &out->byzantine_validators[out->n_byzantine]);
            if (rc != CMT_OK) {
                goto fail;
            }
            out->n_byzantine++;
            break;
        }
        case 5:                                  /* timestamp */
            if (wt != 2u || r_ld(in, len, &i, &p, &n) != CMT_OK ||
                cmt_pb_timestamp_unmarshal(p, n, &out->timestamp) != CMT_OK) {
                rc = CMT_REJECT;
                goto fail;
            }
            break;
        default:
            i = start;
            if (pb_skip(in, len, &i) != CMT_OK) {
                rc = CMT_REJECT;
                goto fail;
            }
            break;
        }
    }
    if (out->conflicting_block == NULL) {
        rc = CMT_REJECT;                         /* LightBlockFromProto(nil) */
        goto fail;
    }
    rc = cmt_lca_validate_basic(out);            /* :415-416 */
    if (rc != CMT_OK) {
        goto fail;
    }
    return CMT_OK;
fail:
    cmt_lca_release(out);
    return rc;
}

/* cometbft@v0.38.26 types/evidence.go:223-231 ToProto + Marshal */
int cmt_lca_bytes(const cmt_lca_evidence_t *l, uint8_t **out, size_t *out_len)
{
    uint8_t *lbb = NULL, *buf = NULL;
    size_t   lbn = 0, cap, k;
    uint8_t  tsb[32];
    size_t   tsn, before;
    pb_w_t   w;
    int      rc;

    if (l == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    *out = NULL;
    *out_len = 0;
    if (l->conflicting_block == NULL ||
        (l->n_byzantine != 0u && l->byzantine_validators == NULL)) {
        return CMT_REJECT;
    }
    rc = cmt_light_block_encode(&l->conflicting_block->lb, &lbb, &lbn);
    if (rc != CMT_OK) {
        return rc;
    }
    cap = lbn + l->n_byzantine * (LCA_PUBKEY_PB_MAX + 16u) + 128u;
    buf = (uint8_t *)malloc(cap);
    if (buf == NULL) {
        free(lbb);
        return CMT_FAULT;
    }
    w_init(&w, buf, cap);
    rc = cmt_pb_timestamp_marshal(&l->timestamp, tsb, sizeof(tsb), &tsn);
    if (rc != CMT_OK) {
        goto done;
    }
    before = w.i;                                   /* 5, ALWAYS */
    w_raw(&w, tsb, tsn);
    wf_close_msg(&w, 5, before);
    wf_varint(&w, 4, (uint64_t)l->total_voting_power);
    for (k = l->n_byzantine; k > 0u; k--) {         /* 3, backwards */
        cmt_pb_validator_t pbv;
        uint8_t            vb[LCA_PUBKEY_PB_MAX];
        size_t             vn;

        rc = cmt_validator_to_proto(&l->byzantine_validators[k - 1u], &pbv);
        if (rc == CMT_OK) {
            rc = cmt_pb_validator_marshal(&pbv, vb, sizeof(vb), &vn);
        }
        if (rc != CMT_OK) {
            goto done;
        }
        wf_bytes_elem(&w, 3, vb, vn);
    }
    wf_varint(&w, 2, (uint64_t)l->common_height);
    before = w.i;                                   /* 1, POINTER */
    w_raw(&w, lbb, lbn);
    wf_close_msg(&w, 1, before);
    rc = w_finish(&w, out_len);
    if (rc == CMT_OK) {
        *out = buf;
        buf = NULL;
    }
done:
    free(lbb);
    free(buf);
    return rc;
}

/* cometbft@v0.38.26 types/evidence.go:318-327 — Hash(), the Size-1 copy
 * verbatim. */
int cmt_lca_hash(const cmt_lca_evidence_t *l, uint8_t out[CMT_TMHASH_SIZE])
{
    const cmt_header_t *h;
    uint8_t             hh[CMT_TMHASH_SIZE];
    uint8_t             vbuf[10];
    uint8_t             pre[CMT_TMHASH_SIZE + 10];
    size_t              n;
    int                 rc;

    if (l == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (l->conflicting_block == NULL ||
        l->conflicting_block->lb.signed_header == NULL ||
        l->conflicting_block->lb.signed_header->header == NULL) {
        return CMT_REJECT;
    }
    h = l->conflicting_block->lb.signed_header->header;
    rc = cmt_header_hash(h, hh);                          /* :320 */
    if (rc != CMT_OK) {
        return rc;
    }
    n = put_varint(l->common_height, vbuf);               /* :319 */
    memset(pre, 0, sizeof(pre));
    memcpy(pre, hh, (size_t)CMT_TMHASH_SIZE - 1u);        /* :321 Size-1 */
    memcpy(pre + CMT_TMHASH_SIZE, vbuf, n);               /* :322 */
    return cmt_tmhash_sum(pre, (size_t)CMT_TMHASH_SIZE + n, out);
}

/* ══ dispatch on the wire wrapper ═════════════════════════════════════ */

/* Read ONLY common_height (field 2) and timestamp (field 5) out of a body
 * that was validated; no light block is decoded. */
static int lca_scan(const cmt_pb_bytes_t *raw, int64_t *height,
                    cmt_time_t *ts)
{
    size_t i = 0;

    if (height != NULL) {
        *height = 0;
    }
    if (ts != NULL) {
        *ts = CMT_TIME_ZERO;
    }
    while (i < raw->len) {
        int32_t        fieldnum;
        uint32_t       wt;
        size_t         start = i;
        const uint8_t *p;
        size_t         n;
        uint64_t       v;

        if (r_tag(raw->data, raw->len, &i, &fieldnum, &wt) != CMT_OK) {
            return CMT_REJECT;
        }
        if (fieldnum == 2 && wt == 0u) {
            if (cmt_pb_get_uvarint(raw->data, raw->len, &i, &v) != CMT_OK) {
                return CMT_REJECT;
            }
            if (height != NULL) {
                *height = (int64_t)v;
            }
        } else if (fieldnum == 5 && wt == 2u) {
            if (r_ld(raw->data, raw->len, &i, &p, &n) != CMT_OK ||
                (ts != NULL &&
                 cmt_pb_timestamp_unmarshal(p, n, ts) != CMT_OK)) {
                return CMT_REJECT;
            }
        } else {
            i = start;
            if (pb_skip(raw->data, raw->len, &i) != CMT_OK) {
                return CMT_REJECT;
            }
        }
    }
    return CMT_OK;
}

int cmt_evidence_item_validate(const cmt_pb_evidence_t *ev)
{
    cmt_lca_evidence_t l;
    uint8_t           *re = NULL;
    size_t             re_len = 0;
    int                rc;

    if (ev == NULL) {
        return CMT_FAULT;
    }
    if (ev->has_duplicate_vote_evidence && ev->has_light_client_attack_evidence) {
        return CMT_REJECT;
    }
    if (ev->has_duplicate_vote_evidence) {
        cmt_duplicate_vote_evidence_t d;

        return cmt_dve_from_proto(&ev->duplicate_vote_evidence, &d);
    }
    if (!ev->has_light_client_attack_evidence) {
        return CMT_REJECT;                                   /* :540-541 */
    }
    rc = cmt_lca_decode(ev->light_client_attack_evidence.data,
                        ev->light_client_attack_evidence.len, &l);
    if (rc != CMT_OK) {
        return rc;
    }
    /* the item must be re-encodable: every hash is over Bytes(), the
     * canonical re-marshal of the decoded struct (evidence.go:223-231) */
    rc = cmt_lca_bytes(&l, &re, &re_len);
    free(re);
    cmt_lca_release(&l);
    return rc;
}

int cmt_evidence_item_hash(const cmt_pb_evidence_t *ev,
                           uint8_t out[CMT_TMHASH_SIZE])
{
    cmt_lca_evidence_t l;
    int                rc;

    if (ev == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (ev->has_duplicate_vote_evidence && !ev->has_light_client_attack_evidence) {
        return cmt_dve_hash(&ev->duplicate_vote_evidence, out);
    }
    if (!ev->has_light_client_attack_evidence ||
        ev->has_duplicate_vote_evidence) {
        return CMT_REJECT;
    }
    rc = cmt_lca_decode(ev->light_client_attack_evidence.data,
                        ev->light_client_attack_evidence.len, &l);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_lca_hash(&l, out);
    cmt_lca_release(&l);
    return rc;
}

int cmt_evidence_item_height(const cmt_pb_evidence_t *ev, int64_t *out)
{
    if (ev == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (ev->has_duplicate_vote_evidence && !ev->has_light_client_attack_evidence) {
        return cmt_dve_height(&ev->duplicate_vote_evidence, out);
    }
    if (!ev->has_light_client_attack_evidence ||
        ev->has_duplicate_vote_evidence) {
        return CMT_REJECT;
    }
    return lca_scan(&ev->light_client_attack_evidence, out, NULL);
}

int cmt_evidence_item_time(const cmt_pb_evidence_t *ev, cmt_time_t *out)
{
    if (ev == NULL || out == NULL) {
        return CMT_FAULT;
    }
    if (ev->has_duplicate_vote_evidence && !ev->has_light_client_attack_evidence) {
        return cmt_dve_time(&ev->duplicate_vote_evidence, out);
    }
    if (!ev->has_light_client_attack_evidence ||
        ev->has_duplicate_vote_evidence) {
        return CMT_REJECT;
    }
    return lca_scan(&ev->light_client_attack_evidence, NULL, out);
}

size_t cmt_evidence_item_upper_bound(const cmt_pb_evidence_t *ev)
{
    if (ev == NULL ||
        (ev->has_duplicate_vote_evidence && ev->has_light_client_attack_evidence)) {
        return 0u;
    }
    if (ev->has_duplicate_vote_evidence) {
        return cmt_dve_upper_bound(&ev->duplicate_vote_evidence);
    }
    if (ev->has_light_client_attack_evidence) {
        /* The bound is sized from the REAL canonical re-marshal, which is
         * what is hashed and stored (it can be larger than the received
         * bytes: an omitted field the canonical form writes), and never
         * below the received length. 0 = the item does not decode. */
        cmt_lca_evidence_t l;
        uint8_t           *re = NULL;
        size_t             re_len = 0, raw = ev->light_client_attack_evidence.len;
        int                rc;

        if (cmt_lca_decode(ev->light_client_attack_evidence.data, raw, &l)
            != CMT_OK) {
            return 0u;
        }
        rc = cmt_lca_bytes(&l, &re, &re_len);
        cmt_lca_release(&l);
        free(re);
        if (rc != CMT_OK) {
            return 0u;
        }
        return (re_len > raw ? re_len : raw) + 1u;
    }
    return 0u;
}

int cmt_evidence_item_canonical(const cmt_pb_evidence_t *ev, uint8_t **buf,
                                cmt_pb_evidence_t *out)
{
    cmt_lca_evidence_t l;
    size_t             n = 0;
    int                rc;

    if (ev == NULL || buf == NULL || out == NULL) {
        return CMT_FAULT;
    }
    *buf = NULL;
    *out = *ev;
    if (!ev->has_light_client_attack_evidence ||
        ev->has_duplicate_vote_evidence) {
        return CMT_OK;                  /* branch 1 has one encoding */
    }
    rc = cmt_lca_decode(ev->light_client_attack_evidence.data,
                        ev->light_client_attack_evidence.len, &l);
    if (rc != CMT_OK) {
        return rc;
    }
    rc = cmt_lca_bytes(&l, buf, &n);
    cmt_lca_release(&l);
    if (rc != CMT_OK) {
        return rc;
    }
    out->light_client_attack_evidence.data = *buf;
    out->light_client_attack_evidence.len  = n;
    return CMT_OK;
}

int cmt_evidence_item_bytes(const cmt_pb_evidence_t *ev, uint8_t *out,
                            size_t cap, size_t *out_len)
{
    if (ev == NULL || out == NULL || out_len == NULL) {
        return CMT_FAULT;
    }
    if (ev->has_duplicate_vote_evidence && !ev->has_light_client_attack_evidence) {
        return cmt_dve_bytes(&ev->duplicate_vote_evidence, out, cap, out_len);
    }
    if (!ev->has_light_client_attack_evidence ||
        ev->has_duplicate_vote_evidence) {
        return CMT_REJECT;
    }
    /* Bytes() is the canonical re-marshal of the DECODED struct
     * (types/evidence.go:223-231), not the received bytes */
    {
        cmt_lca_evidence_t l;
        uint8_t           *re = NULL;
        size_t             re_len = 0;
        int                rc;

        rc = cmt_lca_decode(ev->light_client_attack_evidence.data,
                            ev->light_client_attack_evidence.len, &l);
        if (rc != CMT_OK) {
            return rc;
        }
        rc = cmt_lca_bytes(&l, &re, &re_len);
        cmt_lca_release(&l);
        if (rc != CMT_OK) {
            return rc;
        }
        if (re_len > cap) {
            free(re);
            return CMT_REJECT;
        }
        if (re_len != 0u) {
            memcpy(out, re, re_len);
        }
        *out_len = re_len;
        free(re);
        return CMT_OK;
    }
}

/* ══ errors ═══════════════════════════════════════════════════════════ */

/* cometbft@v0.38.26 types/evidence.go:575-577 — NewErrEvidenceOverflow().
 * A plain constructor; it does NOT check that got > max, exactly as the
 * reference does not. */
int cmt_new_err_evidence_overflow(int64_t max, int64_t got,
                                  cmt_ev_error_t *out)
{
    if (out == NULL) {
        return CMT_FAULT;
    }
    out->code = CMT_EV_ERR_OVERFLOW;
    out->max  = max;                                             /* :576 */
    out->got  = got;                                             /* :576 */
    return CMT_OK;
}
