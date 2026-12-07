#!/usr/bin/env python3
r"""Independent oracle for the remaining HF-10 known-answer vectors (plan row
T-4, "author != C author"): trie legs L9..L13 sample leaves, the SYSTEM v8
composition, the Z-32 digest, the Z-22 output id and settlement tx_hash, and
the Z-04 refund coin id.

Run:  python3 -I -B hf10_kat_oracle.py > hf10_kat_oracle_out.txt
Pure standard library (hashlib SHA3-512). No C is called, nothing is built.

FIXED INPUTS: every byte string is lab(label, n) = first n bytes of
SHA3-512("hf10_t4/" + label [+ "/1", "/2" ...]) and every integer is a
literal written next to its use below. The output prints each input.

PROVENANCE (what was read; nothing else)
  Author != the author of the HF-10 C code. NOT opened: shared/dnac/
  ledger_roots_v2.c/.h, nodus_witness_v2_trie.c, nodus_witness_v2_slash.c,
  nodus_witness_rt_native.c, nodus_v2_spend.c, nodus/tests/test_hf10_*.c,
  nodus/tests/test_v2_slash*.c. Read:
    * docs/plans/approved/2026-12-04-hf10.md lines 1-20 (header and the
      2026-12-04 L11 clarification), 144, 148, 154-155, 185 (rows F-31,
      F-35, F-41, F-42, F-72), 342-343 (6.2), 328-336 (5.5), 394-411
      (7.1-7.3), 416-420 (8.1), 424-428 (8.2), 430-436 (8.3);
    * docs/plans/decisions/2026-12-04-hf10-blueteam-answers.md lines 1-64
      (items 4-8);
    * nodus/tests/vectors/hf9_kat_oracle.py lines 205-262 (primitives,
      tag16 = ASCII zero-padded to 16, lab), 270-312 (tags, SYS leg list),
      977-1004 (compose = SHA3-512(tag16 || legs 64 B each));
    * shared/dnac/tests/hf9_vote_oracle.py lines 125-140 (tag16) and
      shared/dnac/tests/hf10_vote_oracle.py lines 1-60 (docstring format);
    * existing (HF-6 / HF-9 era, not HF-10) layouts used for the L9 / L10 /
      L13 leaf bodies, which the plan names but does not spell out:
      nodus/src/witness/nodus_witness_validator.h lines 285-320 (5389 B
      validator body, field offsets), nodus_witness_delegation.h lines
      195-215 (144 B delegation body), nodus_witness_chain_config.c lines
      570-585 and 628-664 (33 B record, leaf hash = SHA3-512(0x00 || raw)),
      nodus/include/nodus/nodus_types.h lines 353-357 (single tag bytes
      0x02 validator, 0x03 delegation, 0x05 chain config).

HONEST LABEL
  Written from the plan text (with the three existing-layout reads above for
  bodies the plan does not spell out). It has NOT been compared with the C
  here; it proves only that the stated plan bytes hash as printed. Where the
  plan fixes no byte the line "UNDETERMINED BY PLAN: ..." is printed and, for
  the comparison only, the alternative readings are printed side by side
  without choosing. The primary column for a hash is the plan's own PROPOSED
  form where the plan names one. Self-consistency of fixtures proves nothing
  about the choice of fixtures.
"""
import hashlib
import struct


def sha3(b):
    return hashlib.sha3_512(bytes(b)).digest()


def be1(x): return struct.pack(">B", x)
def be2(x): return struct.pack(">H", x)
def be4(x): return struct.pack(">I", x)
def be8(x): return struct.pack(">Q", x)


def tag16(s):
    raw = s.encode("ascii")
    assert len(raw) <= 16
    return raw + b"\x00" * (16 - len(raw))


def lab(label, n=64):
    out = b""
    i = 0
    while len(out) < n:
        out += sha3(b"hf10_t4/" + label.encode("ascii") +
                    (b"" if i == 0 else b"/" + str(i).encode("ascii")))
        i += 1
    return out[:n]


def X(b):
    return bytes(b).hex()


def P(*a):
    print(*a)


def sec(t):
    P()
    P("=" * 72)
    P(t)
    P("=" * 72)


def pb(name, b, full=True):
    P("%s [%d bytes]" % (name, len(b)))
    P("  " + (X(b) if full else X(b[:32]) + "...(truncated, sha3-512 below)"))
    if not full:
        P("  sha3-512(%s) = %s" % (name, X(sha3(b))))


def und(what):
    P("UNDETERMINED BY PLAN: " + what)


def outer(inner):
    """RFC 6962 style outer hash: SHA3-512(0x00 || inner) (plan 7.2 forms)."""
    return sha3(b"\x00" + inner)


# ---------------------------------------------------------------- L9 ----
sec("L9 validator leaf (plan 7.2 row L9; F-31; body layout from validator.h)")
vid = lab("L9/validator_id")
owner = lab("L9/owner_fp")
cpk = lab("L9/consensus_pubkey", 2592)
ppk = b"\x00" * 2592   # both pending fields zero (validator.h strict reader)
f = [
    ("validator_id", vid),
    ("owner_fp", owner),
    ("consensus_pubkey", cpk),
    ("pending_consensus_pubkey", ppk),
    ("consensus_key_effective_epoch u64", be8(0)),
    ("self_stake u64", be8(2000000 * 10**8)),
    ("total_delegated u64", be8(5000 * 10**8)),
    ("external_delegated u64", be8(3000 * 10**8)),
    ("commission_bps u16", be2(500)),
    ("pending_commission_bps u16", be2(0)),
    ("pending_effective_block u64", be8(0)),
    ("status u8", be1(1)),
    ("active_since_block u64", be8(1440)),
    ("unstake_commit_block u64", be8(0)),
    ("last_validator_update_block u64", be8(2160)),
    ("consecutive_missed_epochs u64", be8(0)),
]
body = b"".join(v for _, v in f)
assert len(body) == 5389
for n, v in f:
    if len(v) > 64:
        P("  %s: %d bytes, sha3-512 = %s" % (n, len(v), X(sha3(v))))
    else:
        P("  %s = %s" % (n, X(v)))
pb("L9 body", body, full=False)
TAG_VALIDATOR = b"\x02"
pre9 = TAG_VALIDATOR + body
pb("L9 leaf preimage = TAG_VALIDATOR(0x02) || body", pre9, full=False)
inner9 = sha3(pre9)
P("L9 key (validator_id raw, 64) = " + X(vid))
P("L9 inner hash SHA3-512(preimage)          = " + X(inner9))
P("L9 VALUE primary (plan) SHA3-512(0x00||inner) = " + X(outer(inner9)))
P("L9 VALUE alternative named by plan (inner)    = " + X(inner9))
P("L9 trie path (plan 7.1: SHA3-512(canonical key)) = " + X(sha3(vid)))
und("the numeric value of TAG_VALIDATOR in 7.2 (plan names the symbol only; "
    "0x02 one byte is taken from nodus_types.h:353, F-31 cites the same header)")
und("which of outer / inner is final for L9 (plan: outer primary, inner is "
    "'alternative'; both printed)")
und("the validators JOIN v2_validator_roles field mapping beyond 'the 5389-byte "
    "v2 body' (owner_fp from roles per F-32); body offsets taken from validator.h")

# --------------------------------------------------------------- L10 ----
sec("L10 delegation leaf (plan 7.2 row L10; F-31; body from delegation.h)")
dlg = lab("L10/delegator_fp")
vlv = lab("L10/validator_id")
amount, dat = 1500 * 10**8, 2100
body10 = dlg + vlv + be8(amount) + be8(dat)
assert len(body10) == 144
P("delegator_hash = " + X(dlg))
P("validator_hash = " + X(vlv))
P("amount = %d  delegated_at_block = %d" % (amount, dat))
pb("L10 body (delegator_fp||validator_id||amount||delegated_at)", body10)
pre10 = b"\x03" + body10
pb("L10 leaf preimage = TAG_DELEGATION(0x03) || body", pre10)
inner10 = sha3(pre10)
key10 = dlg + vlv
pb("L10 key = delegator_hash||validator_hash (7.2: PK column order)", key10)
P("L10 inner = " + X(inner10))
P("L10 VALUE (plan) SHA3-512(0x00||inner) = " + X(outer(inner10)))
P("L10 trie path SHA3-512(key128) = " + X(sha3(key10)))
und("whether the validator-first order of F-31 / delegation.h ('order "
    "(validator_id, delegator_fp)') or the delegator-first key of 7.2 governs "
    "the TRIE KEY; 7.2 says delegator||validator and is used above. The "
    "alternative key validator||delegator printed next for comparison only")
alt10 = vlv + dlg
P("L10 alternative key (validator||delegator) path = " + X(sha3(alt10)))
und("numeric TAG_DELEGATION value (0x03 one byte taken from nodus_types.h:354)")

# --------------------------------------------------------------- L11 ----
sec("L11 slash record NDS.SLASHREC.v1 (plan 6.2 + header clarification + answers item 8)")
sv = lab("L11/validator_id")
rec_cut = dict(kind=1, infraction_height=1000, evidence_block=1010,
               cut_boundary=1440, q=330000000, status=2, cut_source=1,
               cut_amount=20000 * 10**8)
rec_new = dict(rec_cut, status=1, cut_source=0, cut_amount=0)


def l11_fields(r):
    # column order of 6.2: kind, infraction_height, evidence_block,
    # cut_boundary, q, status, cut_source, cut_amount
    return (be1(r["kind"]) + be8(r["infraction_height"]) +
            be8(r["evidence_block"]) + be8(r["cut_boundary"]) +
            be8(r["q"]) + be1(r["status"]) + be1(r["cut_source"]) +
            be8(r["cut_amount"]))


for nm, r in (("CUT record (status 2, cut_source 1)", rec_cut),
              ("RECORDED record (status 1, cut_source 0 not cut)", rec_new)):
    P("--- " + nm)
    P("validator_id = " + X(sv))
    P("fields = " + str(r))
    fl = l11_fields(r)
    assert len(fl) == 1 + 8 * 4 + 1 + 1 + 8
    pb("fields (kind u8|infr u64|evid u64|cutb u64|q u64|status u8|cut_source u8|cut_amount u64)", fl)
    # variant A: fields exactly as headed (no validator_id in the value)
    preA = tag16("NDS.SLASHREC.v1") + fl
    pb("variant A preimage = TAG16 || fields", preA)
    inA = sha3(preA)
    P("variant A inner = " + X(inA))
    P("variant A VALUE SHA3-512(0x00||inner) = " + X(outer(inA)))
    # variant B: validator_id first (as a leaf body that repeats the key)
    preB = tag16("NDS.SLASHREC.v1") + sv + fl
    pb("variant B preimage = TAG16 || validator_id || fields", preB)
    inB = sha3(preB)
    P("variant B inner = " + X(inB))
    P("variant B VALUE SHA3-512(0x00||inner) = " + X(outer(inB)))
P("L11 key (validator_id raw) = " + X(sv))
P("L11 trie path SHA3-512(key) = " + X(sha3(sv)))
und("whether validator_id[64] is part of the NDS.SLASHREC.v1 value preimage "
    "(6.2 says 'fields BE' over the column list that starts with validator_id; "
    "the answers record item 8 gives widths only for the other eight columns). "
    "Variant A omits it, variant B includes it first")
und("the numeric encoding of status / kind / cut_source beyond the 1-byte "
    "width (values 1,2 / 1,2 / 0,1,2 are the plan's column meanings)")
und("whether the outer SHA3-512(0x00||...) wrapper applies to L11 (6.2 says "
    "SHA3-512(0x00 || SHA3-512(TAG16 ...)); applied above as the plan states)")

# --------------------------------------------------------------- L12 ----
sec("L12 committed evidence NDS.EVCOMMIT.v1 (plan 7.2 row L12, 5.5)")
eh = lab("L12/evidence_hash")
evh = 1005
pre12 = tag16("NDS.EVCOMMIT.v1") + eh + be8(evh)
P("evidence hash (key, 64 raw) = " + X(eh))
P("evidence height = %d (its OWN height, 5.5)" % evh)
pb("L12 preimage = TAG16 || hash || height BE8", pre12)
in12 = sha3(pre12)
P("L12 inner = " + X(in12))
P("L12 VALUE SHA3-512(0x00||inner) = " + X(outer(in12)))
P("L12 trie path SHA3-512(hash) = " + X(sha3(eh)))

# --------------------------------------------------------------- L13 ----
sec("L13 chain config (plan 7.2 row L13, F-72; record layout from chain_config.c)")
pid, nv, eb, cb, nonce = 26, 0x1234567890ABCDEF, 780000, 779000, 7
raw = be1(pid) + be8(nv) + be8(eb) + be8(cb) + be8(nonce)
assert len(raw) == 33
P("param_id=%d new_value=%d effective_block=%d commit_block=%d proposal_nonce=%d"
  % (pid, nv, eb, cb, nonce))
pb("L13 record (33 B: param_id u8 || new_value || effective_block || commit_block || proposal_nonce, BE8)", raw)
key13 = be1(pid) + be8(eb)
pb("L13 key = param_id u8 || effective_block BE8", key13)
leaf13 = sha3(b"\x00" + raw)
P("L13 existing leaf hash SHA3-512(0x00||record33) = " + X(leaf13))
P("L13 VALUE primary (plan: existing leaf hash)    = " + X(leaf13))
P("L13 VALUE alternative ('its outer 0x00 form'), read as SHA3-512(0x00||leaf hash) = "
  + X(outer(leaf13)))
P("L13 trie path SHA3-512(key9) = " + X(sha3(key13)))
und("what 'its outer 0x00 form' means for L13: the existing leaf hash already "
    "carries a 0x00 prefix, so the alternative is printed as a double prefix "
    "only as one reading")
und("the empty-table L13 root versus the tagged empty root of today (plan 7.3 "
    "'Not established')")

# ------------------------------------------------------------ SYS v8 ----
sec("SYS v8 composition (plan 7.3; leg list of SYS v7 from hf9_kat_oracle.py)")
names = ["L9 validator", "L10 delegation", "L13 chain_config", "validator_set",
         "domain_registry", "manifest", "attendance", "treasury", "storage",
         "bcopy", "vstat", "stmem", "L11 slash record", "L12 committed evidence"]
legs = [lab("SYS8/leg/" + n) for n in names]
for i, (n, l) in enumerate(zip(names, legs), 1):
    P("leg %2d %-24s = %s" % (i, n, X(l)))
sys8 = sha3(tag16("NDS.SYS.v8") + b"".join(legs))
P("SYS v8 = SHA3-512(TAG16 'NDS.SYS.v8' || 14 legs x 64 B) = " + X(sys8))
# control: same legs as SYS v7 first 12 composition (reference form)
sys7 = sha3(tag16("NDS.SYS.v7") + b"".join(legs[:12]))
P("control: SYS v7 form over legs 1-12 only (tag NDS.SYS.v7) = " + X(sys7))
und("the order of the two appended legs (plan 7.3 'L11 and L12 are appended "
    "after SYS v7's last' and P-5 'L11 / L12 appended': L11 then L12 is the "
    "listing order only); swapped order printed for comparison:")
sys8s = sha3(tag16("NDS.SYS.v8") + b"".join(legs[:12] + [legs[13], legs[12]]))
P("SYS v8 with L12 before L11 = " + X(sys8s))
und("the final leg count (plan 7.3: 'Exact leg count and positions are part "
    "of P-5'; 14 here = 12 + 2 appended; position of the 'storage' leg stays "
    "9 as in v7)")

# ------------------------------------------------------------- Z-32 -----
sec("Z-32 NDS.MSIGAUTH.v1 (plan 8.1 option (a))")
lad = lab("Z32/leg_auth_digest")
P("leg_auth_digest = " + X(lad))
addrs3 = sorted(lab("Z32/addr/%d" % i) for i in range(3))
for dc in (1, 3):
    al = addrs3[:dc]
    for i, a in enumerate(al):
        P("addr[%d] = %s" % (i, X(a)))
    pre = tag16("NDS.MSIGAUTH.v1") + lad + be1(dc) + b"".join(al)
    pb("Z-32 preimage dcount=%d" % dc, pre, full=False)
    P("Z-32 msig_digest dcount=%d = %s" % (dc, X(sha3(pre))))
und("the order relation for 'strictly ascending' addresses (bytewise compare "
    "of the 64 raw bytes is used above; plan 8.1 says only 'carried "
    "(strictly ascending) order')")
und("whether addr is the raw 64 bytes or the 128-char hex text (plan: addr[64], "
    "raw taken)")

# ------------------------------------------------------------- Z-22 -----
sec("Z-22 output id and settlement tx_hash (plan 8.2)")
cid = lab("Z22/chain_id", 32)
fp = lab("Z22/fingerprint", 64)
seed = lab("Z22/seed", 32)
P("chain_id[32] = " + X(cid))
P("fingerprint (64 raw) = " + X(fp))
P("seed[32] = " + X(seed))
for nm, fh in (("lowercase hex", X(fp).encode("ascii")),
               ("uppercase hex", X(fp).upper().encode("ascii"))):
    pre = tag16("NDS.OUTID.v1") + cid + fh + seed
    assert len(fh) == 128
    P("wire output id (fp_hex %s) = %s" % (nm, X(sha3(pre))))
P("(preimage length %d)" % len(pre))
und("the letter case of fp_hex[128] in NDS.OUTID.v1 (plan gives 'fp_hex[128]' "
    "only); both printed, the first is lowercase")
H = 987654
pre_s8 = tag16("NDS.SETTLE.v2") + cid + be8(H)
pre_s4 = tag16("NDS.SETTLE.v2") + cid + be4(H)
P("H = %d" % H)
P("settlement tx_hash (H as BE8) = " + X(sha3(pre_s8)))
P("settlement tx_hash (H as BE4) = " + X(sha3(pre_s4)))
und("the width of H in 'NDS.SETTLE.v2' (plan: 'H BE'); BE8 and BE4 printed")
P("old gen<=6 settlement form for reference: SHA3-512('settlement' || H BE8) = "
  + X(sha3(b"settlement" + be8(H))))
und("the byte width of H in the existing settlement form (F-41 says "
    "'settlement' || H, no width) - control only, not a plan byte")

# ------------------------------------------------------------- Z-04 -----
sec("Z-04 refund coin id (plan 8.3)")
iid = lab("Z04/intent_id")
P("intent_id (64 raw assumed) = " + X(iid))
pre04 = iid + b"\x24" + be4(300)
pb("refund id preimage = intent_id || 0x24 || u32be(300)", pre04)
P("refund coin id = SHA3-512(preimage) = " + X(sha3(pre04)))
und("the byte width of intent_id (plan 8.3 and F-41 name 'intent_id' only; "
    "64 bytes assumed because it is a SHA3-512 digest, F-35)")

# ------------------------------------------- the C tests' own fixtures -----
# Added 2026-12-07 (main) after the final Sol code check found the sections
# above use different fixture inputs than the C KAT tests, so their values
# cannot be compared with the C literals directly. Below: the SAME formulas
# as above (plan 8.1 / 8.2 / 8.3; lowercase fp_hex, H BE8, raw 64-byte
# addresses), applied to the C tests' INPUT bytes only (memset fills read
# from nodus/tests/test_hf10_z22.c test_kat, test_hf10_z32.c test_kat,
# test_hf10_z04.c C1). No C literal is read; compare the printed values with
# the literals in those files by hand.
sec("the C KAT tests' fixtures through the formulas above (compare by hand)")
c_fp = b"ab" * 64                       # test_hf10_z22.c: 'a','b' x 64 (already hex text)
c_seed = b"\x07" * 32
c_cid = b"\x42" * 32
c_H = 640000
P("Z-22 output id, chain 0x42x32, fp 'ab'x64, seed 0x07x32 = "
  + X(sha3(tag16("NDS.OUTID.v1") + c_cid + c_fp + c_seed)))
P("Z-22 settlement tx_hash gen 7, chain 0x42x32, H 640000 BE8 = "
  + X(sha3(tag16("NDS.SETTLE.v2") + c_cid + be8(c_H))))
P("settlement tx_hash gen <= 6 control, H 640000 BE8 = "
  + X(sha3(b"settlement" + be8(c_H))))
c_d = b"\x11" * 64                       # test_hf10_z32.c test_kat
c_a = [b"\x22" * 64, b"\x33" * 64]
for dc in (1, 2):
    P("Z-32 msig_digest digest 0x11x64, dcount %d = %s"
      % (dc, X(sha3(tag16("NDS.MSIGAUTH.v1") + c_d + be1(dc) + b"".join(c_a[:dc])))))
c_iid = b"\x5d" * 64                     # test_hf10_z04.c C1
P("Z-04 refund coin id, intent 0x5Dx64 = " + X(sha3(c_iid + b"\x24" + be4(300))))
