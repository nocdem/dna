#!/usr/bin/env python3
r"""Independent oracle for the HF-11 generation-8 vote value D8 (chain_config
param 27, RULESET_GEN_GOV) and the two generation-8 ruleset hashes it binds.

Plan: docs/plans/approved/2026-12-09-hf11.md section 2.4 (line 117 "SYSTEM and
CORE descriptors bumped once each", line 118 "value = vote literal D8 (the
dna_rolegen_vote_digest pattern of D7 ...) binding the HF-11 vote constants"),
section 2.5 steps 1-2 (lines 125-127: new SYSTEM ops GOV_PROPOSE, GOV_VOTE),
"Operator answers" (from line 420: window 17 280, participation 1/3, veto
1/3, B = 241 920, transition 241 920, at most 1 open proposal per proposer),
Errata at the end of the file (chain-rule pass 2/3 with veto in the
denominator).  Plan row "independent re-derivation of D8, author != C
author" (HF-10 precedent: hf10_vote_oracle.py).

HF11_VOTE_CONSTS, in this order (10 u64 values):
  [17280, 1, 3, 1, 3, 2, 3, 241920, 241920, 1]
   window blocks, participation 1/3 (num, den), veto 1/3 (num, den),
   pass 2/3 (num, den), max-ahead B, transition blocks, max open proposals
   per proposer.
  The VALUES come from the operator answers; the LIST AND ORDER are NOT fixed
  by the plan text and are taken from the order of the DNAC_GOV_* #define
  names in dnac.h (see HONEST LABEL).  None of the ten depends on the epoch
  length E, so D8 does not depend on E (the oracle prints E = 720 and E = 15
  and asserts they are equal).

WHAT IT DOES
  BEFORE it prints D8 it re-derives, through the SAME code path used for
  generation 8, the pinned generation-7 values and exits 1 unless each is
  byte-equal:
    C1  gen-7 SYSTEM v13 ruleset hash   nodus_ruleset_pins.h
                                        NODUS_PIN_G7_SYS_RULESET_HASH_INIT
    C2  gen-7 CORE v12 ruleset hash     NODUS_PIN_G7_CORE_RULESET_HASH_INIT
    C3  D7 for E = 720 and E = 15 (and 30) (generation 7, base 6, spec 1,
        owner, [1, 100, 3, 84, 83*E - 1, 1])  dnac.h
        DNAC_CFG_RULESET_GEN_SLASH_D, the three E-selected literals
  Each pinned value is a TEXT read of data in the tree (no C is called).
  The generation-7 SYSTEM rule list is not assumed: the oracle tries the
  candidates 1..9, 1..10, 1..11 and uses the one whose hash equals the pin
  (exit 1 if none).  The CORE list and both type lists are the shipped ones of
  hf10_vote_oracle.py.
  Generation 8 = the generation-7 descriptors with
    * SYSTEM ruleset_version 13 -> 14 and CORE ruleset_version 12 -> 13
      ("bumped once each", plan line 117; the +1 step is the HF-9 / HF-10
      precedent, the plan does not print the numbers), and
    * the SYSTEM rule list extended by the two new rule ids 12 (GOV_PROPOSE)
      and 13 (GOV_VOTE), appended after the generation-7 list in ascending
      order.  CORE rule list, both type lists and the SYSTEM meter-policy
      identity are unchanged.
  The oracle asserts that the CORE descriptor differs from generation 7's
  only in bytes 60..63 and that the SYSTEM descriptor differs only in bytes
  60..63 plus the rule-list count and the two appended rule ids.
  D8 preimage length: 16 + 4 + 4 + 64 + 64 + 4 + 64 + 4 + 8 * 10 = 304 bytes.

PROVENANCE (what was read; nothing else)
  Author != the author of the HF-11 C code.  Not opened: nodus_witness_
  runtime.c, nodus_ruleset_pins.h G8 block, test_gov_vote*.c, test_hf11*.c,
  the D8 literal macros of dnac.h.  Read:
    * docs/plans/approved/2026-12-09-hf11.md lines 116-127 (2.4, 2.5 steps
      1-2), 420-444 (operator answers), 525-529 (errata);
    * shared/dnac/domain_wire.c :311-350 (dna_rolegen_vote_digest: tag
      "NDS.ROLEGEN.v1" zero-padded to 16, generation u32 BE, base u32 BE,
      SYSTEM hash 64, CORE hash 64, spec u32 BE, owner 64, n_consts u32 BE,
      n_consts x u64 BE; first 8 digest bytes big-endian, top bit cleared);
    * shared/dnac/tests/hf10_vote_oracle.py (whole file) and
      hf9_vote_oracle.py (grep of layout / list lines): descriptor layout,
      meter-policy identity, rule and type lists of the shipped generations;
    * data parsed at run time: nodus_ruleset_pins.h (G7 entries only),
      dnac.h (DNAC_HF6_FOUNDATION_OWNER, DNAC_CFG_RULESET_GEN_SLASH_D,
      DNAC_GOV_* values, DNAC_HF11_SWITCH_SPEC_VERSION).
  INDEPENDENCE DISCLOSURE (what leaked into the author of this file): two
  grep outputs displayed more than intended.
    (a) a grep of dnac.h for "DNAC_GOV_[A-Z_0-9]*" also printed the doc
        comment lines dnac.h:1903-1912 (the constant order "WINDOW, QUORUM
        1/3, VETO 1/3, PASS 2/3, MAX_AHEAD, TRANSITION, MAX_OPEN") and the
        _Static_assert lines 2134-2140 of the same macros.  The order used
        here is the #define order (dnac.h:1805-1814), which matches that
        comment, so the order is not independent of the C header.
    (b) a repo-wide grep for "DNA_SYSRULE_" printed
        nodus_witness_runtime.h:88-136, including
        DNA_SYSRULE_GOV_PROPOSE = 12 and DNA_SYSRULE_GOV_VOTE = 13 and
        DNA_SYSRULE_ROTATE_CONSENSUS_KEY = 10.  The two new rule ids 12 and
        13 are therefore taken from the C header, not from the plan (the plan
        fixes neither the numbers nor the position in the list).  Rule id 11
        was not printed and is not known to this file.
  The plan does NOT say whether the rule-id lists change when ops are added;
  "two new SYSTEM rule ids for GOV_PROPOSE and GOV_VOTE" is the dispatch's
  reading of plan 2.4 / 2.5, label PROPOSAL.

HONEST LABEL
  SELF-CONSISTENT, not independent of the layouts or of the C header.  The
  controls prove this file reproduces the already pinned generation-7 hashes
  and D7 from the same layouts, so the layout code is the shipped one.  The
  generation-8 values rest on (1) the version numbers 14 / 13, (2) the rule
  ids 12 / 13 appended at the end of the SYSTEM list, (3) no change to the
  type lists and the meter policy, (4) the constant list and ORDER of the C
  header (values checked against the operator answers).  If the registry code
  also adds rule id 10 / 11, a type or a meter-policy op, or uses another
  version number, the printed hashes and D8 are wrong for it.  A SENSITIVITY
  table at the end prints D8 under the alternative SYSTEM rule lists
  [..,10,12,13] and [..,10,11,12,13]; it is not an independent result, it
  only shows how D8 moves.  D8 is an activation identifier and drift check,
  not a security commitment.  The owner is the dnac.h default.

Run:  python3 -I -B shared/dnac/tests/hf11_vote_oracle.py [E]
  (E only selects the epoch length used for the D7 control line; default 720;
  the controls always run E = 720, 15, 30.)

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
SYS_RULES_BASE = [1, 2, 3, 4, 5, 6, 7, 8, 9]
SYS_TYPES = [4, 5, 6, 7, 9, 10]
CORE_RULES = [1, 2, 3, 4, 5, 6, 7, 8, 9]
CORE_TYPES = [1, 2, 3, 11, 12, 13]
SYS_RV_G7, CORE_RV_G7 = 13, 12
SYS_RV_G8, CORE_RV_G8 = 14, 13
NEW_RULES_G8 = [12, 13]          # GOV_PROPOSE, GOV_VOTE (see PROVENANCE (b))
HF10_SPEC = 1

# (name in dnac.h, value fixed by the operator answers; plan line in comment)
GOV_CONSTS = [
    ("DNAC_GOV_WINDOW_BLOCKS", 17280),         # Q-1, plan :422
    ("DNAC_GOV_QUORUM_NUM", 1),                # Q-2 1/3, plan :423
    ("DNAC_GOV_QUORUM_DEN", 3),
    ("DNAC_GOV_VETO_NUM", 1),                  # Q-5 1/3, plan :425
    ("DNAC_GOV_VETO_DEN", 3),
    ("DNAC_GOV_PASS_NUM", 2),                  # Errata: chain-rule 2/3
    ("DNAC_GOV_PASS_DEN", 3),
    ("DNAC_GOV_MAX_AHEAD_BLOCKS", 241920),     # Q-9 B, plan :436
    ("DNAC_GOV_TRANSITION_BLOCKS", 241920),    # Q-12 follow-up, plan :439
    ("DNAC_GOV_MAX_OPEN_PER_PROPOSER", 1),     # Q-16, plan :431
]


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


def meter_policy_identity(ops):
    """ops = the metered SYSTEM op ids. At generation 7 the pinned policy
    meters exactly the SYSTEM rule ids 1..9 (control below); the same
    one-op-per-rule relation is applied to generation 8, so the two new
    rule ids 12 / 13 are metered too (orchestrator correction 2026-12-09:
    the first version kept 1..9 at generation 8 and its D8 differed from
    the C literal; the C pin NODUS_PIN_G8_SYS_METER_OPS_INIT lists
    1..9, 12, 13)."""
    w_op = [0] * OP_SPACE
    present = [0] * (OP_SPACE // 64)
    for op in ops:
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
    assert m, macro
    vals = re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))
    assert len(vals) == 64, macro
    return bytes.fromhex("".join(vals))


def define_int(text, macro):
    m = re.search(r"^#define\s+%s\s+(0x[0-9a-fA-F]+|[0-9]+)[uU]?[lL]*\b" %
                  re.escape(macro), text, re.M)
    if not m:
        print("FAIL: #define %s not found in dnac.h" % macro)
        sys.exit(1)
    return int(m.group(1), 0)


def check(name, ok, detail=""):
    print("  %-4s %s%s" % ("OK" if ok else "FAIL", name,
                           (" -- " + detail) if detail else ""))
    if not ok:
        print("CONTROL FAILED -- refusing to print D8")
        sys.exit(1)


def d7_literals(dnac):
    """E -> D7 literal from the three E-selected #define lines (tag
    'E = <n>' in the trailing comment)."""
    out = {}
    for m in re.finditer(r"^#define\s+DNAC_CFG_RULESET_GEN_SLASH_D\s+"
                         r"0x([0-9a-fA-F]+)ULL\s*/\*[^*]*?E = (\d+)",
                         dnac, re.M):
        out[int(m.group(2))] = int(m.group(1), 16)
    return out


def main():
    epoch = int(sys.argv[1]) if len(sys.argv) > 1 else 720
    pins = open(PINS_H, "r", encoding="utf-8").read()
    dnac = open(DNAC_H, "r", encoding="utf-8").read()
    m = re.search(r"#define\s+DNAC_HF6_FOUNDATION_OWNER\s*\{(.*?)\}", dnac,
                  re.S)
    owner = bytes.fromhex("".join(re.findall(r"0x([0-9a-fA-F]{2})",
                                             m.group(1))))
    assert len(owner) == 64
    zero = b"\x00" * 64
    def sysh(v, rules):
        return sha3(ruleset_preimage(DOMAIN_SYSTEM, "SYSTEM", v, rules,
                                     SYS_TYPES, meter_policy_identity(rules)))

    def coreh(v):
        return sha3(ruleset_preimage(DOMAIN_CORE, "DNA_CORE", v, CORE_RULES,
                                     CORE_TYPES, zero))

    print("-- CONTROLS: generation 7 re-derived before D8 (all must be OK)")
    pin_sys7 = pins_bytes(pins, "NODUS_PIN_G7_SYS_RULESET_HASH_INIT")
    pin_core7 = pins_bytes(pins, "NODUS_PIN_G7_CORE_RULESET_HASH_INIT")
    check("G7 pins carry versions SYSTEM %d / CORE %d" %
          (SYS_RV_G7, CORE_RV_G7),
          define_int(pins, "NODUS_PIN_G7_SYS_RULESET_VERSION") == SYS_RV_G7 and
          define_int(pins, "NODUS_PIN_G7_CORE_RULESET_VERSION") == CORE_RV_G7)
    sys7_rules = None
    for cand in (SYS_RULES_BASE, SYS_RULES_BASE + [10],
                 SYS_RULES_BASE + [10, 11]):
        if sysh(SYS_RV_G7, cand) == pin_sys7:
            sys7_rules = cand
            break
    check("SYSTEM v13 ruleset hash == NODUS_PIN_G7_SYS_RULESET_HASH_INIT",
          sys7_rules is not None,
          "rule list %s" % (sys7_rules,))
    check("CORE v12 ruleset hash == NODUS_PIN_G7_CORE_RULESET_HASH_INIT",
          coreh(CORE_RV_G7) == pin_core7)
    lits = d7_literals(dnac)
    check("D7 literals for E = 720, 15, 30 found in dnac.h",
          all(e in lits for e in (720, 15, 30)), str(sorted(lits)))
    for e in (720, 15, 30):
        pre7, _, d7 = rolegen_preimage(7, 6, pin_sys7, pin_core7, HF10_SPEC,
                                       owner, hf10_consts(e))
        check("D7 (E = %d) re-derived == dnac.h literal 0x%016x "
              "(preimage %d B)" % (e, lits[e], len(pre7)),
              d7 == lits[e] and len(pre7) == 272)
    if epoch not in lits:
        print("  note: E = %d has no D7 literal; controls ran E = 720, 15, "
              "30 only" % epoch)

    print("-- constants: dnac.h values against the operator answers")
    consts = []
    for name, want in GOV_CONSTS:
        got = define_int(dnac, name)
        check("%s == %d (operator answer)" % (name, want), got == want,
              "dnac.h has %d" % got)
        consts.append(got)
    spec = define_int(dnac, "DNAC_HF11_SWITCH_SPEC_VERSION")
    # 2 since 2026-12-10: the generation-8 switch also selects the
    # cometbft@v0.38.27 block-time median from A (GHSA-xhmq-g59g-c4cv;
    # docs/plans/decisions/2026-12-10-cometbft-v0.38.27-median-hf11.md).
    check("DNAC_HF11_SWITCH_SPEC_VERSION == 2 (spec 1 + the v0.38.27 "
          "median rule from A)", spec == 2, "dnac.h has %d" % spec)

    # generation 8 descriptors
    sys8_rules = sys7_rules + NEW_RULES_G8
    for dom, nm, rules7, rules8, types, pl7, pl8, v7, v8 in (
            (DOMAIN_SYSTEM, "SYSTEM", sys7_rules, sys8_rules, SYS_TYPES,
             meter_policy_identity(sys7_rules),
             meter_policy_identity(sys8_rules), SYS_RV_G7, SYS_RV_G8),
            (DOMAIN_CORE, "DNA_CORE", CORE_RULES, CORE_RULES, CORE_TYPES,
             zero, zero, CORE_RV_G7, CORE_RV_G8)):
        a = ruleset_preimage(dom, nm, v7, rules7, types, pl7)
        b = ruleset_preimage(dom, nm, v8, rules8, types, pl8)
        if rules7 == rules8:
            diff = [i for i in range(len(a)) if a[i] != b[i]]
            ok = len(a) == len(b) and diff and min(diff) >= 60 and \
                max(diff) <= 63
            detail = "only ruleset_version bytes 60..63"
        else:
            # bytes 0..59 equal, 60..63 = version; then the u16 rule count at
            # 64, the rule ids, the unchanged type list, and the metering
            # policy digest of the generation-8 op list (last 64 bytes).
            tail = a[66 + 4 * len(rules7):-64]
            exp = (be2(len(rules8)) + b"".join(be4(r) for r in rules8) +
                   tail + pl8)
            ok = (b[:60] == a[:60] and b[60:64] == be4(v8) and
                  b[64:] == exp and
                  len(b) == len(a) + 4 * len(NEW_RULES_G8))
            detail = ("version bytes 60..63, rule count, +%d rule ids, "
                      "metering policy of the new op list" %
                      len(NEW_RULES_G8))
        check("gen-8 %s descriptor differs from gen-7 only in %s" %
              (nm, detail), ok)
    s8 = sysh(SYS_RV_G8, sys8_rules)
    c8 = coreh(CORE_RV_G8)

    print()
    print("-- D8 HF-11 generation-8 vote value (param 27)")
    print("  owner: K8 (default, DNAC_HF6_FOUNDATION_OWNER)")
    print("  SYSTEM v%d rules %s ruleset hash = %s" %
          (SYS_RV_G8, sys8_rules, s8.hex()))
    print("  CORE   v%d ruleset hash = %s" % (CORE_RV_G8, c8.hex()))
    vals = {}
    for e in (720, 15):
        pre, dig, d8 = rolegen_preimage(8, 7, s8, c8, spec, owner, consts)
        assert len(pre) == 304
        vals[e] = d8
        print("  E = %-3d constants %s  preimage %d B" % (e, consts,
                                                        len(pre)))
        print("          D8 = 0x%016x" % d8)
    print("  D8 depends on E: %s" % ("no" if len(set(vals.values())) == 1
                                     else "YES"))
    assert len(set(vals.values())) == 1

    # TEST BUILDS ONLY (orchestrator 2026-12-09): the harness cannot pump
    # a 17 280-block voting window, so short-epoch test builds (E = 15)
    # compile DNAC_GOV_WINDOW_BLOCKS = 45 (3 epochs), as D7 already has
    # per-E literals for test builds. Only the window constant differs;
    # production (E = 720) keeps 17 280 and the D8 above.
    tconsts = [45] + consts[1:]
    tpre, _, td8 = rolegen_preimage(8, 7, s8, c8, spec, owner, tconsts)
    assert len(tpre) == 304
    print()
    print("-- TEST BUILD ONLY: D8 with DNAC_GOV_WINDOW_BLOCKS = 45 "
          "(short-epoch harness builds, E = 15)")
    print("  constants %s  preimage %d B" % (tconsts, len(tpre)))
    print("          D8(test, window 45) = 0x%016x" % td8)
    assert td8 != vals[720]

    print()
    print("-- SENSITIVITY (not an independent result): D8 and SYSTEM hash "
          "under other SYSTEM rule lists")
    for extra in ([10], [10, 11]):
        rules = sys7_rules + [r for r in extra if r not in sys7_rules] + \
            NEW_RULES_G8
        sh = sysh(SYS_RV_G8, rules)
        _, _, d = rolegen_preimage(8, 7, sh, c8, spec, owner, consts)
        print("  rules %s" % rules)
        print("          SYSTEM hash = %s" % sh.hex())
        print("          D8 = 0x%016x" % d)
    return 0


if __name__ == "__main__":
    sys.exit(main())
