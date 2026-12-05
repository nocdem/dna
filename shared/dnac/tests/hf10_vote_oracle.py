#!/usr/bin/env python3
r"""Independent oracle for the HF-10 generation-7 vote value D7 (chain_config
param 26, RULESET_GEN_SLASH) and the two generation-7 ruleset hashes it binds.

Plan: docs/plans/approved/2026-12-04-hf10.md section 4.1 (D7 =
dna_rolegen_vote_digest(7, 6, SYS-gen7 ruleset hash, CORE-gen7 ruleset hash,
spec_version 1, the Foundation owner, HF10_VOTE_CONSTS)), sections 6.4 / 6.5
and 14 P-9 / P-12 for the constants, and plan row T-4 ("author != C author").
Precedent (format and honesty label): hf9_vote_oracle.py.

HF10_VOTE_CONSTS, in this order (6 u64 values):
  [1, 100, 3, 84, 83*E - 1, 1]
   base cut numerator 1, base cut denominator 100, correlation multiplier 3,
   window W = 84 epochs (P-9), evidence max age N = 83*E - 1 blocks (P-12),
   evidence max age duration D = 1 nanosecond (P-12).
  N depends on the compiled epoch length E (production 720, short-epoch 15).

WHAT IT DOES
  BEFORE it prints D7 it re-derives, through the SAME code path used for
  generation 7, the pinned generation-6 values and exits 1 unless each is
  byte-equal:
    C1  gen-6 SYSTEM v12 ruleset hash   nodus_ruleset_pins.h
                                        NODUS_PIN_G6_SYS_RULESET_HASH_INIT
    C2  gen-6 CORE v11 ruleset hash     NODUS_PIN_G6_CORE_RULESET_HASH_INIT
    C3  D6 (generation 6, base 5, spec 1, owner, [1024, 4, 4, 16])
                                        dnac.h DNAC_CFG_RULESET_GEN_TRIE_D
  Each pinned value is a TEXT read of data in the tree (no C is called).
  Generation 7 = the generation-6 descriptors with ONLY ruleset_version
  bumped (SYSTEM 12 -> 13, CORE 11 -> 12); the oracle asserts each
  descriptor preimage differs from generation 6's only in the version bytes
  (bytes 60..63). D7 preimage length: 16 + 4 + 4 + 64 + 64 + 4 + 64 + 4 +
  8 * 6 = 272 bytes (n = 6 constants).

PROVENANCE (what was read; nothing else)
  Author != the author of the HF-10 C code. Not opened: nodus_witness_
  runtime.c / .h, test_hf10_kat.c, test_hf10_activation.c, the D7 literal
  lines (DNAC_CFG_RULESET_GEN_SLASH_D*) of dnac.h, the G7 block of
  nodus_ruleset_pins.h. Read:
    * docs/plans/approved/2026-12-04-hf10.md sections 4.1 (lines 239-245),
      6.5 (366-376), 14 P-9 / P-12 (512, 515);
    * shared/dnac/domain_wire.c :290-349 (dna_rolegen_vote_digest: tag
      "NDS.ROLEGEN.v1" zero-padded to 16, generation u32 BE, base u32 BE,
      SYSTEM hash 64, CORE hash 64, spec u32 BE, owner 64, n_consts u32 BE,
      n_consts x u64 BE; first 8 digest bytes big-endian, top bit cleared);
    * shared/dnac/tests/hf9_vote_oracle.py (whole file: descriptor layout,
      meter-policy identity layout, rule/type lists of the shipped
      generations, re-written here; confirmed only by the controls);
    * data parsed at run time: nodus/include/nodus/nodus_ruleset_pins.h
      (G6 entries only), dnac/include/dnac/dnac.h (DNAC_HF6_FOUNDATION_OWNER,
      DNAC_CFG_RULESET_GEN_TRIE_D);
    * nodus_ruleset_pins.h lines 308-349 were located by grep -n of the
      macro names only (G6 version numbers 11 / 12 confirmed).

HONEST LABEL
  SELF-CONSISTENT, not independent of the layouts. The controls prove this
  file reproduces the already pinned generation-6 hashes and D6 from the same
  layouts, so the layout code is the shipped one; the generation-7 values
  rest on the plan's rule ("only ruleset_version bumped", 13 / 12; the plan
  text of 4.1 also says "with rule lists changed as 6-8 require", which this
  oracle does NOT model: if the registry code adds a rule, a type, an op, or
  uses another version number, the printed hashes and D7 are wrong for it)
  and on the constants listed above. A later change to the constants, their
  order, the owner, or E makes D7 differ. D7 is an activation identifier and
  drift check, not a security commitment. The owner is the dnac.h default.

Run:  python3 -I -B shared/dnac/tests/hf10_vote_oracle.py

Copyright (c) 2026 nocdem
SPDX-License-Identifier: Apache-2.0
"""

import sys

sys.dont_write_bytecode = True

import hashlib  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import struct  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PINS_H = os.path.join(REPO, "nodus", "include", "nodus",
                      "nodus_ruleset_pins.h")
DNAC_H = os.path.join(REPO, "dnac", "include", "dnac", "dnac.h")

DOMAIN_SYSTEM = 0
DOMAIN_CORE = 1
RULESET_DESC_VERSION = 2
METER_POLICY_VERSION = 2
MAX_BLOCK_ENV_BYTES = 2 * 1048576
OP_SPACE = 256
SYS_RULES = [1, 2, 3, 4, 5, 6, 7, 8, 9]
SYS_TYPES = [4, 5, 6, 7, 9, 10]
CORE_RULES = [1, 2, 3, 4, 5, 6, 7, 8, 9]
CORE_TYPES = [1, 2, 3, 11, 12, 13]
HF9_VOTE_CONSTS = [1024, 4, 4, 16]
SYS_RV_G6, CORE_RV_G6 = 12, 11
SYS_RV_G7, CORE_RV_G7 = 13, 12


def hf10_consts(e):
    return [1, 100, 3, 84, 83 * e - 1, 1]


def sha3(b):
    return hashlib.sha3_512(bytes(b)).digest()


def be2(x):
    return struct.pack(">H", x)


def be4(x):
    return struct.pack(">I", x)


def be8(x):
    return struct.pack(">Q", x)


def tag16(s):
    raw = s.encode("ascii")
    assert len(raw) <= 16
    return raw + b"\x00" * (16 - len(raw))


def name32(s):
    raw = s.encode("ascii")
    return raw + b"\x00" * (32 - len(raw))


def meter_policy_identity(max_op):
    w_op = [0] * OP_SPACE
    present = [0] * (OP_SPACE // 64)
    for op in range(1, max_op + 1):
        w_op[op] = 1
        present[op // 64] |= 1 << (op % 64)
    pre = tag16("NDS.METPOLID.v1") + be4(METER_POLICY_VERSION)
    for w in (1, 1, 1, 1, 1, 1, 1, MAX_BLOCK_ENV_BYTES):
        pre += be8(w)
    for w in w_op:
        pre += be8(w)
    for w in present:
        pre += be8(w)
    assert len(pre) == 2164
    return sha3(pre)


def ruleset_preimage(domain_id, name, version, rules, types, policy):
    assert len(policy) == 64
    return (tag16("NDS.RULESET.v1") + be4(RULESET_DESC_VERSION) +
            be4(domain_id) + name32(name) + be4(1) + be4(version) +
            be2(len(rules)) + b"".join(be4(r) for r in rules) +
            be2(len(types)) + bytes(types) + policy)


def rolegen_preimage(gen, base, sys_h, core_h, spec, owner, consts):
    assert len(sys_h) == 64 and len(core_h) == 64 and len(owner) == 64
    pre = (tag16("NDS.ROLEGEN.v1") + be4(gen) + be4(base) + sys_h + core_h +
           be4(spec) + owner + be4(len(consts)) +
           b"".join(be8(c) for c in consts))
    assert len(pre) == 16 + 4 + 4 + 128 + 4 + 64 + 4 + 8 * len(consts)
    dig = sha3(pre)
    return pre, dig, int.from_bytes(dig[:8], "big") & 0x7FFFFFFFFFFFFFFF


def pins_bytes(text, macro):
    m = re.search(r"#define\s+%s\s*\{\s*\\?(.*?)\}" % re.escape(macro), text,
                  re.S)
    vals = re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))
    assert len(vals) == 64, macro
    return bytes.fromhex("".join(vals))


def check(name, ok, detail=""):
    print("  %-4s %s%s" % ("OK" if ok else "FAIL", name,
                           (" -- " + detail) if detail else ""))
    if not ok:
        print("CONTROL FAILED -- refusing to print D7")
        sys.exit(1)


def main():
    pins = open(PINS_H, "r", encoding="utf-8").read()
    dnac = open(DNAC_H, "r", encoding="utf-8").read()
    m = re.search(r"#define\s+DNAC_HF6_FOUNDATION_OWNER\s*\{(.*?)\}", dnac,
                  re.S)
    owner = bytes.fromhex("".join(re.findall(r"0x([0-9a-fA-F]{2})",
                                             m.group(1))))
    assert len(owner) == 64
    d6_lit = int(re.search(r"#define\s+DNAC_CFG_RULESET_GEN_TRIE_D\s+"
                           r"0x([0-9a-fA-F]+)ULL", dnac).group(1), 16)
    zero = b"\x00" * 64
    pol = meter_policy_identity(9)

    def sysh(v):
        return sha3(ruleset_preimage(DOMAIN_SYSTEM, "SYSTEM", v, SYS_RULES,
                                     SYS_TYPES, pol))

    def coreh(v):
        return sha3(ruleset_preimage(DOMAIN_CORE, "DNA_CORE", v, CORE_RULES,
                                     CORE_TYPES, zero))

    print("-- CONTROLS: generation 6 re-derived before D7 (all must be OK)")
    check("SYSTEM v12 ruleset hash == NODUS_PIN_G6_SYS_RULESET_HASH_INIT",
          sysh(SYS_RV_G6) == pins_bytes(pins,
                                        "NODUS_PIN_G6_SYS_RULESET_HASH_INIT"))
    check("CORE v11 ruleset hash == NODUS_PIN_G6_CORE_RULESET_HASH_INIT",
          coreh(CORE_RV_G6) == pins_bytes(
              pins, "NODUS_PIN_G6_CORE_RULESET_HASH_INIT"))
    pre6, _, d6 = rolegen_preimage(6, 5, sysh(SYS_RV_G6), coreh(CORE_RV_G6),
                                   1, owner, HF9_VOTE_CONSTS)
    check("D6 re-derived == dnac.h DNAC_CFG_RULESET_GEN_TRIE_D "
          "0x%016x (preimage %d B)" % (d6_lit, len(pre6)),
          d6 == d6_lit and len(pre6) == 256)

    # generation 7: only ruleset_version bumped
    for dom, nm, rules, types, pl, v6, v7 in (
            (DOMAIN_SYSTEM, "SYSTEM", SYS_RULES, SYS_TYPES, pol,
             SYS_RV_G6, SYS_RV_G7),
            (DOMAIN_CORE, "DNA_CORE", CORE_RULES, CORE_TYPES, zero,
             CORE_RV_G6, CORE_RV_G7)):
        a = ruleset_preimage(dom, nm, v6, rules, types, pl)
        b = ruleset_preimage(dom, nm, v7, rules, types, pl)
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        check("gen-7 %s descriptor differs from gen-6 only in "
              "ruleset_version bytes 60..63" % nm,
              len(a) == len(b) and diff and min(diff) >= 60 and
              max(diff) <= 63)
    s7, c7 = sysh(SYS_RV_G7), coreh(CORE_RV_G7)

    print()
    print("-- D7 HF-10 generation-7 vote value (param 26)")
    print("  owner: K8 (default, DNAC_HF6_FOUNDATION_OWNER)")
    print("  SYSTEM v%d ruleset hash = %s" % (SYS_RV_G7, s7.hex()))
    print("  CORE   v%d ruleset hash = %s" % (CORE_RV_G7, c7.hex()))
    vals = {}
    for e in (720, 15, 30):
        consts = hf10_consts(e)
        pre, dig, d7 = rolegen_preimage(7, 6, s7, c7, 1, owner, consts)
        assert len(pre) == 272
        vals[e] = d7
        print("  E = %-3d constants %s  preimage %d B" % (e, consts,
                                                        len(pre)))
        print("          D7 = 0x%016x" % d7)
    assert len(set(vals.values())) == 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
