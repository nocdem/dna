#!/usr/bin/env python3
# storage_offline_model.py - the settlement table of the storage-offline rule,
# written from docs/plans/2026-12-25-storage-offline-build-conditions.md section 2
# (and, for the old rule, from the comment block of nodus_witness_v2_storage.h),
# NOT from nodus_storage_pure.c: the harness compares the chain with this table,
# so the two must not share a body.
#
#   storage_offline_model.py selftest
#       the table checked against hand-written rows; exit 0 / 1.
#   storage_offline_model.py alt CAP FP8      total paid if that member were in W
#   storage_offline_model.py choose SEATS K   the K-th yes/no assignment of the seats
#                                             with 1/2 < yes/(yes+no) < 2/3
#   storage_offline_model.py fraction Y NV    exit 0 iff 1/2 < Y/(Y+NV) < 2/3
#   storage_offline_model.py settle CAP POST
#       CAP  the inputs of one epoch H, captured by test_light_storage.sh in the
#            second half of the next epoch (the reports of H are pruned at H+2E):
#              meta|H|L|P|pool|payday|E                 L = 0: the OLD rule
#              seat|index|fp16|power                    the committee, index = report seat
#              mem|fp|held_union|grace_until|old|payee  members of set(H), node_fp ASC;
#                                                       old = their counter before the
#                                                       settlement (-1: not in set(H+E))
#              rep|seat|bitmap_hex                      the committed reports of H
#              acc|owner_fp|amount                      accruals before the settlement
#              chk|owner_fp|member_fp                   that member's owner has no seat:
#                                                       its accrual is the share alone
#              off|owner_fp                             a node that was off or wiped in the
#                                                       step: its seat's reward may differ,
#                                                       its income is not compared
#       POST what the chain says after the settlement (read at a tip in [B, B+E)):
#              pool|balance
#              acc|owner_fp|amount
#              cnt|fp|counter                           set_members(B).fail_streak
#       Prints one line per member
#              RES|H|fp|verdict|hold|in_grace|in_W|paid|old|new|compared
#       (compared 1: what the chain credited to the owner was checked, see cmd_settle)
#       then  SUM|H|total_paid|W|budget  and exits 0 when pool, counters and the
#       compared incomes equal the table; else prints FAIL|reason and exits 1.
import sys

OK, NOT, NOEV = "OK", "NOT_OK", "NO_EVIDENCE"


def step_new(L, old, hold, in_grace, verdict):
    """Counter after one settled epoch under the NEW rule at L (section 2)."""
    park = L + 11
    if verdict == NOEV:
        return old
    if hold:
        if verdict == OK:
            return 0
        if in_grace and old == 0:
            return 0
        return old + 1 if old <= park - 1 else park
    if old < L:
        return old
    if verdict == OK:
        return old + 1 if old <= park - 1 else 0
    return old + 1 if old <= park - 1 else park


def step_old(old, hold, in_grace, verdict):
    """The OLD rule: limit 3, return 15, grace and no evidence leave it."""
    if in_grace or verdict == NOEV:
        return old
    if hold and verdict == OK:
        return 0
    if old >= 3:
        return 0 if old >= 14 else old + 1
    if not hold:
        return old
    return old + 1


def verdict_of(I, Y, total):
    if 2 * I <= total:
        return NOEV
    return OK if 3 * Y > 2 * I else NOT


def settle(L, P, pool, members, reports, seats):
    """members: dicts fp, held_union, grace_until, old (members of set(H), in
    bit order); reports: {seat: bitmap bytes}; seats: [(index, fp16, power)].
    Returns (rows, W, budget, f1). H is in `m['H']`."""
    total = sum(s[2] for s in seats)
    rep = sum(p for (i, _f, p) in seats if i in reports)
    f1 = 2 * rep > total
    rows = []
    for bit, m in enumerate(members):
        hold = m["held_union"] > 0
        in_grace = m["H"] < m["grace_until"]
        old = m["old"]
        if not f1:
            rows.append(dict(fp=m["fp"], verdict="F1", hold=hold, in_grace=in_grace,
                             inW=False, weight=0, old=old, new=old))
            continue
        I = Y = 0
        for (i, f16, p) in seats:
            if i not in reports or m["fp"].startswith(f16):
                continue                  # not reporting, or the member's own seat
            I += p
            bm = reports[i]
            if bit // 8 < len(bm) and (bm[bit // 8] >> (bit % 8)) & 1:
                Y += p
        v = verdict_of(I, Y, total)
        w = P * m["held_union"]
        if L == 0:
            counts = not in_grace
            new = step_old(old, hold, in_grace, v)
        else:
            counts = (not in_grace) or v == OK
            new = step_new(L, old, hold, in_grace, v)
        rows.append(dict(fp=m["fp"], verdict=v, hold=hold, in_grace=in_grace,
                         inW=counts and w > 0, weight=w if counts else 0,
                         old=old, new=new))
    W = sum(r["weight"] for r in rows)
    budget = pool >> 16
    for r in rows:
        r["paid"] = (budget * r["weight"] // W) if (W > 0 and r["verdict"] == OK) else 0
    return rows, W, budget, f1


def parse(path):
    d = {"seat": [], "mem": [], "rep": {}, "acc": {}, "chk": [], "off": set()}
    for line in open(path):
        line = line.rstrip("\n")
        if not line:
            continue
        t = line.split("|")
        if t[0] == "meta":
            d["meta"] = t[1:]
        elif t[0] == "seat":
            d["seat"].append((int(t[1]), t[2], int(t[3])))
        elif t[0] == "mem":
            d["mem"].append(t[1:])
        elif t[0] == "rep":
            d["rep"][int(t[1])] = bytes.fromhex(t[2])
        elif t[0] == "acc":
            d["acc"][t[1]] = int(t[2])
        elif t[0] == "chk":
            d["chk"].append((t[1], t[2]))
        elif t[0] == "off":
            d["off"].add(t[1])
        elif t[0] == "pool":
            d["pool"] = int(t[1])
        elif t[0] == "cnt":
            d.setdefault("cnt", {})[t[1]] = int(t[2])
    return d


def cmd_settle(cap_path, post_path):
    cap, post = parse(cap_path), parse(post_path)
    H, L, P, pool, payday = (int(cap["meta"][i]) for i in range(5))
    members = []
    payee = {}
    for fp, hu, gu, old, py in cap["mem"]:
        if int(old) < 0:
            print("FAIL|member %s of set(%d) is not in set(%d)" % (fp[:8], H, H + int(cap["meta"][5])))
            return 1
        members.append(dict(fp=fp, held_union=int(hu), grace_until=int(gu), old=int(old), H=H))
        payee[fp] = py
    rows, W, budget, f1 = settle(L, P, pool, members, cap["rep"], cap["seat"])
    paid = sum(r["paid"] for r in rows)
    # what the chain really credited to each member's owner (field 11 of RES: 1 =
    # compared with the table, 0 = not compared). An owner without a seat has only
    # this income. A member that is also a validator has the reward of its seat
    # beside it: that is read from the seats that are no storage member, when they
    # all got the same; a seat that was off ('off|fp') is left out on both sides.
    # Nothing can be compared when B pays the owners out.
    done, bad = {}, None
    if not payday:
        diff = {o: post["acc"].get(o, 0) - cap["acc"].get(o, 0) for o in set(cap["acc"]) | set(post["acc"])}
        off = cap["off"]
        light = {fp for _o, fp in cap["chk"]}
        member_owners = set(payee.values())
        seat16 = {s[1] for s in cap["seat"]}
        base = {diff[o] for o in diff if o[:16] in seat16 and o not in member_owners and o not in off}
        for r in rows:
            owner = payee[r["fp"]]
            if r["fp"] in light:
                want = r["paid"]
            elif (len(base) == 1 and owner[:16] in seat16 and owner not in off
                  and sum(1 for o in payee.values() if o == owner) == 1):
                want = r["paid"] + next(iter(base))
            else:
                continue
            done[r["fp"]] = 1
            if diff.get(owner, 0) != want and bad is None:
                bad = "epoch %d: owner %s accrued %d, the table says %d" % (H, owner[:8], diff.get(owner, 0), want)
    for r in rows:
        print("RES|%d|%s|%s|%d|%d|%d|%d|%d|%d|%d" % (H, r["fp"][:8], r["verdict"], r["hold"],
              r["in_grace"], r["inW"], r["paid"], r["old"], r["new"], done.get(r["fp"], 0)))
    print("SUM|%d|%d|%d|%d" % (H, paid, W, budget))
    if post["pool"] != pool - paid:
        print("FAIL|epoch %d: pool 1 went %d -> %d (fell by %d), the table says it falls by %d"
              % (H, pool, post["pool"], pool - post["pool"], paid))
        return 1
    for r in rows:
        got = post.get("cnt", {}).get(r["fp"])
        if got is None:
            print("FAIL|epoch %d: member %s has no row in the set frozen at %d" % (H, r["fp"][:8], H + 2 * int(cap["meta"][5])))
            return 1
        if got != r["new"]:
            print("FAIL|epoch %d: member %s counter %d -> %d (verdict %s, hold %d, grace %d), the table says %d"
                  % (H, r["fp"][:8], r["old"], got, r["verdict"], r["hold"], r["in_grace"], r["new"]))
            return 1
    if bad is not None:
        print("FAIL|" + bad)
        return 1
    return 0


def cmd_alt(cap_path, fp8):
    """The total that would be paid if the member whose fp starts with fp8 were
    counted in W whatever its grace and verdict (the pool is the same)."""
    cap = parse(cap_path)
    H, L, P, pool = (int(cap["meta"][i]) for i in range(4))
    members = [dict(fp=fp, held_union=int(hu), grace_until=(0 if fp.startswith(fp8) else int(gu)),
                    old=int(old), H=H) for fp, hu, gu, old, _py in cap["mem"]]
    rows, W, budget, f1 = settle(L, P, pool, members, cap["rep"], cap["seat"])
    print("ALT|%d|%d|%d" % (H, sum(r["paid"] for r in rows), W))
    return 0


def cmd_choose(seats_path, skip):
    """Seats 'index|fp16|power' -> the skip-th assignment of yes / no to the seats
    (the others do not vote) with 1/2 < yes/(yes+no) < 2/3 strictly and a quorum of
    1/3, most participation first. Prints 'seat|yes|no' lines then 'Y N TOTAL'."""
    import itertools
    seats = [tuple(int(x) if k != 1 else x for k, x in enumerate(l.strip().split("|")))
             for l in open(seats_path) if l.strip()]
    total = sum(s[2] for s in seats)
    cands = []
    for combo in itertools.product(("yes", "no", "-"), repeat=len(seats)):
        Y = sum(s[2] for s, c in zip(seats, combo) if c == "yes")
        N = sum(s[2] for s, c in zip(seats, combo) if c == "no")
        if Y > 0 and N > 0 and fraction_ok(Y, N) and 3 * (Y + N) >= total:
            cands.append((-(Y + N), Y, combo, N))
    cands.sort(key=lambda c: (c[0], c[1], c[2]))
    if skip >= len(cands):
        print("FAIL|no assignment of the seat powers gives a yes share strictly between 1/2 and 2/3")
        return 1
    _p, Y, combo, N = cands[skip]
    for s, c in zip(seats, combo):
        print("%d|%s" % (s[0], c))
    print("%d %d %d" % (Y, N, total))
    return 0


def fraction_ok(Y, NV):
    """yes / (yes + no + veto) strictly above 1/2 and strictly below 2/3."""
    return 2 * Y > Y + NV and 3 * Y < 2 * (Y + NV)


def selftest():
    bad = []

    def chk(name, got, want):
        if got != want:
            bad.append("%s: got %r want %r" % (name, got, want))

    L = 4
    # rows of the table of section 2, new rule (verdict, hold, grace, old) -> counter
    chk("hold OK", step_new(L, 3, 1, 0, OK), 0)
    chk("hold NOT no grace", step_new(L, 0, 1, 0, NOT), 1)
    chk("hold NOEV", step_new(L, 2, 1, 0, NOEV), 2)
    chk("grace OK", step_new(L, 2, 1, 1, OK), 0)
    chk("grace NOT old 0", step_new(L, 0, 1, 1, NOT), 0)
    chk("grace NOT old 2", step_new(L, 2, 1, 1, NOT), 3)
    chk("grace NOEV", step_new(L, 2, 1, 1, NOEV), 2)
    chk("skipped OK below park", step_new(L, 5, 0, 0, OK), 6)
    chk("skipped OK at L+10", step_new(L, 14, 0, 0, OK), 15)
    chk("parked OK -> 0", step_new(L, 15, 0, 0, OK), 0)
    chk("parked NOT stays", step_new(L, 15, 0, 0, NOT), 15)
    chk("above park comes down", step_new(L, 40, 0, 0, NOT), 15)
    chk("above park OK -> 0", step_new(L, 40, 0, 0, OK), 0)
    chk("skipped NOT", step_new(L, 4, 0, 0, NOT), 5)
    chk("skipped NOEV", step_new(L, 7, 0, 0, NOEV), 7)
    chk("no hold below L", step_new(L, 3, 0, 0, NOT), 3)
    chk("no hold in grace is the same", step_new(L, 6, 0, 1, NOT), 7)
    chk("hold NOT at park-1 / above", (step_new(L, 14, 1, 0, NOT), step_new(L, 15, 1, 0, NOT)), (15, 15))
    # the old rule: today's function
    chk("old hold OK at 3", step_old(3, 1, 0, OK), 0)
    chk("old skipped counts", step_old(3, 0, 0, NOT), 4)
    chk("old 14 -> 0", step_old(14, 0, 0, NOT), 0)
    chk("old grace unchanged", step_old(3, 1, 1, NOT), 3)
    chk("old NOEV unchanged", step_old(3, 1, 0, NOEV), 3)
    chk("old hold NOT 0->1", step_old(0, 1, 0, NOT), 1)
    chk("old no hold stays", step_old(2, 0, 0, NOT), 2)
    # a settlement: 3 seats of power 10 each, 3 members (bit 0..2); every seat reports
    seats = [(0, "aa", 10), (1, "bb", 10), (2, "cc", 10)]
    ms = [dict(fp="11" + "0" * 126, held_union=2, grace_until=0, old=0, H=100),
          dict(fp="22" + "0" * 126, held_union=2, grace_until=0, old=0, H=100),
          dict(fp="33" + "0" * 126, held_union=2, grace_until=500, old=0, H=100)]   # in grace
    reps = {0: bytes([0b011]), 1: bytes([0b011]), 2: bytes([0b011])}   # members 0 and 1 seen, 2 not
    pool = 1 << 20
    rows, W, budget, f1 = settle(L, 360, pool, ms, reps, seats)
    chk("f1", f1, True)
    chk("verdicts", [r["verdict"] for r in rows], [OK, OK, NOT])
    # new rule: the member in grace is NOT OK -> not in W; two members of weight 720
    chk("W new", W, 1440)
    chk("budget", budget, 16)
    chk("paid new", [r["paid"] for r in rows], [8, 8, 0])
    chk("grace NOT 0 stays 0", rows[2]["new"], 0)
    rows, W, budget, f1 = settle(0, 360, pool, ms, reps, seats)
    chk("W old (grace has weight 0)", W, 1440)
    chk("paid old", [r["paid"] for r in rows], [8, 8, 0])
    # the same member in grace and OK: paid under the new rule, not under the old
    reps_ok = {0: bytes([0b111]), 1: bytes([0b111]), 2: bytes([0b111])}
    rows, W, budget, f1 = settle(L, 360, pool, ms, reps_ok, seats)
    chk("W new, grace OK", W, 2160)
    chk("paid new, grace OK", [r["paid"] for r in rows], [5, 5, 5])
    rows, W, budget, f1 = settle(0, 360, pool, ms, reps_ok, seats)
    chk("paid old, grace OK", [r["paid"] for r in rows], [8, 8, 0])
    # F1: two of three seats of power 10 is above half; one is not
    rows, W, budget, f1 = settle(L, 360, pool, ms, {0: bytes([7])}, seats)
    chk("f1 fails", f1, False)
    chk("nothing moves", [(r["paid"], r["new"]) for r in rows], [(0, 0)] * 3)
    # own seat excluded: member 0's own seat "11.." does not count
    seats2 = [(0, "11", 10), (1, "bb", 10), (2, "cc", 10)]
    rows, W, budget, f1 = settle(L, 360, pool, ms, {0: bytes([0]), 1: bytes([1]), 2: bytes([1])}, seats2)
    chk("own seat excluded", (rows[0]["verdict"]), OK)    # I = 20, Y = 20
    chk("fraction 4/7", fraction_ok(4, 3), True)
    chk("fraction 2/3 exactly", fraction_ok(4, 2), False)
    chk("fraction 1/2 exactly", fraction_ok(3, 3), False)
    chk("fraction 5/7", fraction_ok(5, 2), False)
    for b in bad:
        print("SELFTEST FAIL: " + b)
    print("selftest: %s" % ("FAILED" if bad else "ok"))
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "selftest":
        sys.exit(selftest())
    if len(sys.argv) == 4 and sys.argv[1] == "alt":
        sys.exit(cmd_alt(sys.argv[2], sys.argv[3]))
    if len(sys.argv) == 4 and sys.argv[1] == "choose":
        sys.exit(cmd_choose(sys.argv[2], int(sys.argv[3])))
    if len(sys.argv) == 4 and sys.argv[1] == "fraction":
        sys.exit(0 if fraction_ok(int(sys.argv[2]), int(sys.argv[3])) else 1)
    if len(sys.argv) == 4 and sys.argv[1] == "settle":
        sys.exit(cmd_settle(sys.argv[2], sys.argv[3]))
    print("usage: storage_offline_model.py selftest | settle CAP POST", file=sys.stderr)
    sys.exit(2)
