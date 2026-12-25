#!/usr/bin/env python3
"""
Independent reference implementation (oracle) of the Nodus Connect sealed
formats: the contact-request box entry (1,929 bytes) and the salt agreement
record (3,248 bytes).

Written from these documents ONLY (the C code, nc_hpke.c, does not exist
when this is written and is never read):

    docs/plans/approved/2026-12-23-contact-request-privacy.md
        sections 3, 4.3, 4.8, 5.1-5.6, 8.1, 8.2 and the Errata
    RFC 9180   (HPKE)        sections 4, 5.1, 5.2, 5.3, 6.1   refs/ietf/rfc9180.txt
    RFC 5869   (HKDF)        sections 2.2, 2.3                refs/ietf/rfc5869.txt
    FIPS 203   (ML-KEM)      Algorithms 3-21, Sections 4.1-4.3, 7.2, 7.3,
                             Table 2 (ML-KEM-1024: k=4 eta1=2 eta2=2 du=11 dv=5),
                             Table 3 (sizes)                  refs/nist-fips-203
    SP 800-38D (AES-GCM)     12-byte nonce, 16-byte tag       refs/nist-sp800-38d
    draft-ietf-hpke-pq-03    section 3 and test vector A.2    refs/ietf/draft-ietf-hpke-pq-03.txt

It contains its own plain ML-KEM-1024 (FIPS 203, pure Python, slow and not
constant time: for test vectors only).

What it does, in this order, and it stops with an error at the first
difference:

  1. Gate 1: takes the outside vector A.2 from the draft's text (when given
     --from-draft) or reads hpke_mlkem1024_a2.json, and checks its lengths.
  2. Gate 2: reproduces A.2 completely from skRm on: pkRm, enc (by
     decapsulation, then re-encapsulation of the recovered message), the
     shared secret, the key schedule (key, base_nonce, exporter_secret), all
     ten ciphertexts and all five exported values. NOT covered: the step
     from ikmR to skRm (the draft's DeriveKeyPair uses a function defined
     only in the draft's unpinned base).
  3. Gate 3: computes the check values printed in plan sections 5.4 and 5.6
     and compares them with the printed ones.
  4. Writes connect_seal_kat.json (our own formats: every intermediate value,
     complete bodies, every refused case with what is needed to open it and
     its unbroken twin).

Honest label: gate 2 is an OUTSIDE check of the primitives and the key
schedule. Everything built in gate 4 is self-consistency with section 5 of
the plan (CRYPTO-02): it proves the C code agrees with this reading, not that
the format is sound.

Usage (deterministic, byte-identical on every run):
    python3 -I web-wallet/test/fixtures/connect_seal_oracle.py
        reads hpke_mlkem1024_a2.json, writes connect_seal_kat.json
    python3 -I web-wallet/test/fixtures/connect_seal_oracle.py --from-draft PATH
        first extracts vector A.2 from the draft text at PATH (its SHA-256
        must match) and writes hpke_mlkem1024_a2.json
    --check   compare instead of writing (exit 1 on any difference)
"""

import hashlib
import hmac
import json
import os
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
A2_PATH = os.path.join(HERE, "hpke_mlkem1024_a2.json")
KAT_PATH = os.path.join(HERE, "connect_seal_kat.json")

DRAFT_SHA256 = "fde0abe7405ac5b756dbc7337faecaafe4fe7739dc3c898fd397b70b03cd0f7a"
DRAFT_A2_FIRST_LINE = 957    # "A.2.  ML-KEM-1024, HKDF-SHA384, AES-256-GCM"
DRAFT_A3_FIRST_LINE = 1237   # "A.3.  QSF-P256-MLKEM768, ..." (first line NOT in A.2)


class OracleError(Exception):
    pass


def die(msg):
    raise OracleError(msg)


def need(cond, msg):
    if not cond:
        die(msg)


def need_eq(name, got, want):
    if got != want:
        die("DIFFERENCE in %s:\n  got  %s\n  want %s"
            % (name, got.hex() if isinstance(got, bytes) else got,
               want.hex() if isinstance(want, bytes) else want))


# ===========================================================================
# ML-KEM-1024, FIPS 203
# ===========================================================================

Q = 3329
K = 4            # Table 2, ML-KEM-1024
ETA1 = 2
ETA2 = 2
DU = 11
DV = 5
EK_LEN = 384 * K + 32         # 1568  (Table 3)
DK_LEN = 768 * K + 96         # 3168
CT_LEN = 32 * (DU * K + DV)   # 1568
SS_LEN = 32


def _bitrev7(i):
    return int("{:07b}".format(i)[::-1], 2)


# Section 4.3: zeta = 17; Algorithm 9 line 5 uses zeta^BitRev7(i); Algorithm 11
# uses zeta^(2*BitRev7(i)+1).
ZETA = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMA = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]
# Appendix A (printed page 44) of the pinned FIPS 203: first row, row 9 start, last entry.
need(ZETA[:8] == [1, 1729, 2580, 3289, 2642, 630, 1897, 848]
     and ZETA[64] == 17 and ZETA[127] == 2154
     and GAMMA[:4] == [17, Q - 17, 2761, Q - 2761],
     "zeta tables disagree with FIPS 203 Appendix A")


def ntt(f):
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = ZETA[i]
            i += 1
            for j in range(start, start + length):
                t = (zeta * f[j + length]) % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def ntt_inv(f):
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, 256, 2 * length):
            zeta = ZETA[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = (zeta * (f[j + length] - t)) % Q
        length *= 2
    return [(x * 3303) % Q for x in f]


def ntt_mul(f, g):
    """Algorithms 11 and 12."""
    h = [0] * 256
    for i in range(128):
        a0, a1 = f[2 * i], f[2 * i + 1]
        b0, b1 = g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMA[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def byte_encode(f, d):
    """Algorithm 5 (little-endian bit packing, d bits per coefficient)."""
    acc = 0
    for i, a in enumerate(f):
        acc |= a << (i * d)
    return acc.to_bytes(32 * d, "little")


def byte_decode(b, d):
    """Algorithm 6 (mod q when d = 12, else mod 2^d)."""
    need(len(b) == 32 * d, "byte_decode length")
    acc = int.from_bytes(b, "little")
    m = Q if d == 12 else (1 << d)
    mask = (1 << d) - 1
    return [((acc >> (i * d)) & mask) % m for i in range(256)]


def compress(x, d):
    """Section 4.2.1 (4.7): round(2^d x / q) mod 2^d, exact integer arithmetic."""
    return ((((x << d) * 2) + Q) // (2 * Q)) % (1 << d)


def decompress(y, d):
    """Section 4.2.1 (4.8): round(q y / 2^d), exact integer arithmetic."""
    return (2 * Q * y + (1 << d)) >> (d + 1)


def _H(s):
    return hashlib.sha3_256(s).digest()


def _J(s):
    return hashlib.shake_256(s).digest(32)


def _G(s):
    r = hashlib.sha3_512(s).digest()
    return r[:32], r[32:]


def _prf(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def sample_ntt(seed34):
    """Algorithm 7 (XOF = SHAKE128)."""
    n = 840
    while True:
        stream = hashlib.shake_128(seed34).digest(n)
        out = []
        p = 0
        while len(out) < 256 and p + 3 <= len(stream):
            c0, c1, c2 = stream[p], stream[p + 1], stream[p + 2]
            p += 3
            d1 = c0 + 256 * (c1 % 16)
            d2 = (c1 // 16) + 16 * c2
            if d1 < Q:
                out.append(d1)
            if d2 < Q and len(out) < 256:
                out.append(d2)
        if len(out) == 256:
            return out
        n *= 2


def sample_poly_cbd(eta, b):
    """Algorithm 8."""
    need(len(b) == 64 * eta, "cbd input length")
    bits = int.from_bytes(b, "little")
    f = []
    for i in range(256):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


_MATRIX_CACHE = {}


def _matrix(rho):
    """A-hat[i][j] = SampleNTT(rho || j || i)   (Algorithm 13 line 5)."""
    m = _MATRIX_CACHE.get(rho)
    if m is None:
        m = [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]
        _MATRIX_CACHE[rho] = m
    return m


def kpke_keygen(d):
    """Algorithm 13."""
    rho, sigma = _G(d + bytes([K]))
    a_hat = _matrix(rho)
    n = 0
    s = []
    for _ in range(K):
        s.append(sample_poly_cbd(ETA1, _prf(ETA1, sigma, n)))
        n += 1
    e = []
    for _ in range(K):
        e.append(sample_poly_cbd(ETA1, _prf(ETA1, sigma, n)))
        n += 1
    s_hat = [ntt(p) for p in s]
    e_hat = [ntt(p) for p in e]
    t_hat = []
    for i in range(K):
        acc = e_hat[i]
        for j in range(K):
            acc = poly_add(acc, ntt_mul(a_hat[i][j], s_hat[j]))
        t_hat.append(acc)
    ek = b"".join(byte_encode(p, 12) for p in t_hat) + rho
    dk = b"".join(byte_encode(p, 12) for p in s_hat)
    return ek, dk


def kpke_encrypt(ek, m, r):
    """Algorithm 14."""
    need(len(ek) == EK_LEN and len(m) == 32 and len(r) == 32, "kpke_encrypt sizes")
    t_hat = [byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(K)]
    rho = ek[384 * K:384 * K + 32]
    a_hat = _matrix(rho)
    n = 0
    y = []
    for _ in range(K):
        y.append(sample_poly_cbd(ETA1, _prf(ETA1, r, n)))
        n += 1
    e1 = []
    for _ in range(K):
        e1.append(sample_poly_cbd(ETA2, _prf(ETA2, r, n)))
        n += 1
    e2 = sample_poly_cbd(ETA2, _prf(ETA2, r, n))
    y_hat = [ntt(p) for p in y]
    u = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K):
            acc = poly_add(acc, ntt_mul(a_hat[j][i], y_hat[j]))   # A^T o y
        u.append(poly_add(ntt_inv(acc), e1[i]))
    mu_bits = byte_decode(m, 1)
    mu = [decompress(b, 1) for b in mu_bits]
    acc = [0] * 256
    for i in range(K):
        acc = poly_add(acc, ntt_mul(t_hat[i], y_hat[i]))
    v = poly_add(poly_add(ntt_inv(acc), e2), mu)
    c1 = b"".join(byte_encode([compress(x, DU) for x in p], DU) for p in u)
    c2 = byte_encode([compress(x, DV) for x in v], DV)
    return c1 + c2


def kpke_decrypt(dk, c):
    """Algorithm 15."""
    need(len(dk) == 384 * K and len(c) == CT_LEN, "kpke_decrypt sizes")
    c1 = c[:32 * DU * K]
    c2 = c[32 * DU * K:]
    u = [[decompress(x, DU) for x in byte_decode(c1[32 * DU * i:32 * DU * (i + 1)], DU)]
         for i in range(K)]
    v = [decompress(x, DV) for x in byte_decode(c2, DV)]
    s_hat = [byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(K)]
    acc = [0] * 256
    for i in range(K):
        acc = poly_add(acc, ntt_mul(s_hat[i], ntt(u[i])))
    w = poly_sub(v, ntt_inv(acc))
    return byte_encode([compress(x, 1) for x in w], 1)


def mlkem_keygen_internal(d, z):
    """Algorithm 16."""
    need(len(d) == 32 and len(z) == 32, "keygen seed sizes")
    ek, dk_pke = kpke_keygen(d)
    dk = dk_pke + ek + _H(ek) + z
    need(len(ek) == EK_LEN and len(dk) == DK_LEN, "keygen output sizes")
    return ek, dk


def mlkem_encaps_internal(ek, m):
    """Algorithm 17."""
    k, r = _G(m + _H(ek))
    return k, kpke_encrypt(ek, m, r)


def mlkem_ek_check(ek):
    """Section 7.2 'Encapsulation key check': length, and the modulus check
    ByteEncode12(ByteDecode12(ek[0:384k])) == ek[0:384k]."""
    if len(ek) != EK_LEN:
        return False
    body = ek[:384 * K]
    for i in range(K):
        chunk = body[384 * i:384 * (i + 1)]
        if byte_encode(byte_decode(chunk, 12), 12) != chunk:
            return False
    return True


def mlkem_encaps(ek, m):
    """Algorithm 20 with the randomness m given (the test-only form)."""
    need(mlkem_ek_check(ek), "encapsulation key check failed")
    return mlkem_encaps_internal(ek, m)


def mlkem_decaps(dk, c):
    """Algorithm 18, with the input checks of Section 7.3."""
    need(len(c) == CT_LEN and len(dk) == DK_LEN, "decaps input type check")
    need(_H(dk[384 * K:768 * K + 32]) == dk[768 * K + 32:768 * K + 64],
         "decaps key hash check")
    dk_pke = dk[:384 * K]
    ek_pke = dk[384 * K:768 * K + 32]
    h = dk[768 * K + 32:768 * K + 64]
    z = dk[768 * K + 64:768 * K + 96]
    m2 = kpke_decrypt(dk_pke, c)
    k2, r2 = _G(m2 + h)
    k_bar = _J(z + c)
    c2 = kpke_encrypt(ek_pke, m2, r2)
    return (k_bar if c != c2 else k2), m2


# ===========================================================================
# HPKE (RFC 9180), single shot, Base mode; KEM = ML-KEM-1024 (0x0042),
# KDF = HKDF-SHA384 (0x0002), AEAD = AES-256-GCM (0x0002)
# ===========================================================================

SUITE_ID = b"HPKE" + (0x0042).to_bytes(2, "big") + (0x0002).to_bytes(2, "big") \
    + (0x0002).to_bytes(2, "big")
V = b"HPKE-v1"
NH = 48    # SHA-384
NK = 32
NN = 12
Z = bytes(NH)   # RFC 5869 2.2: the value of an absent salt, passed explicitly


def hmac384(key, msg):
    return hmac.new(key, msg, hashlib.sha384).digest()


def hkdf_extract(salt, ikm):
    return hmac384(salt if salt else Z, ikm)


def hkdf_expand(prk, info, length):
    need(length <= 255 * NH, "expand length")
    t = b""
    out = b""
    i = 1
    while len(out) < length:
        t = hmac384(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:length]


def labeled_extract(salt, label, ikm):
    return hkdf_extract(salt, V + SUITE_ID + label + ikm)


def labeled_expand(prk, label, info, length):
    return hkdf_expand(prk, length.to_bytes(2, "big") + V + SUITE_ID + label + info, length)


def key_schedule_base(shared_secret, info):
    """RFC 9180 5.1, mode_base (0), empty psk and psk_id. Returns every
    intermediate value and the length of each HMAC input (plan 5.4)."""
    psk_id_hash = labeled_extract(b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(b"", b"info_hash", info)
    ctx = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(shared_secret, b"secret", b"")
    key = labeled_expand(secret, b"key", ctx, NK)
    base_nonce = labeled_expand(secret, b"base_nonce", ctx, NN)
    exporter_secret = labeled_expand(secret, b"exp", ctx, NH)
    return {
        "psk_id_hash": psk_id_hash, "info_hash": info_hash, "context": ctx,
        "secret": secret, "key": key, "nonce": base_nonce,
        "exporter_secret": exporter_secret,
        "input_lengths": {
            "psk_id_hash": len(V + SUITE_ID + b"psk_id_hash"),
            "info_hash": len(V + SUITE_ID + b"info_hash" + info),
            "context": len(ctx),
            "secret": len(V + SUITE_ID + b"secret"),
            "key": len((NK).to_bytes(2, "big") + V + SUITE_ID + b"key" + ctx + b"\x01"),
            "base_nonce": len((NN).to_bytes(2, "big") + V + SUITE_ID + b"base_nonce" + ctx + b"\x01"),
        },
    }


def hpke_export(exporter_secret, exporter_context, length):
    return labeled_expand(exporter_secret, b"sec", exporter_context, length)


def aead_seal(key, nonce, aad, pt):
    out = AESGCM(key).encrypt(nonce, pt, aad)
    return out[:-16], out[-16:]


def aead_open(key, nonce, aad, ct, tag):
    try:
        return AESGCM(key).decrypt(nonce, ct + tag, aad)
    except InvalidTag:
        return None


def hpke_seal_once(pk, info, pt, kem_m):
    """Plan 5.4: (enc, ss) = Encaps(pk); key schedule; seal with sequence
    number 0 and empty associated data."""
    ss, enc = mlkem_encaps(pk, kem_m)
    ks = key_schedule_base(ss, info)
    ct, tag = aead_seal(ks["key"], ks["nonce"], b"", pt)
    return {"enc": enc, "ss": ss, "ks": ks, "ct": ct, "gcm_tag": tag}


def hpke_open_once(dk, enc, ct, tag, info):
    """Decapsulate (always yields a secret: implicit rejection), derive, open.
    Returns the plaintext or None when the integrity check fails."""
    ss, _m = mlkem_decaps(dk, enc)
    ks = key_schedule_base(ss, info)
    return aead_open(ks["key"], ks["nonce"], b"", ct, tag)


# ===========================================================================
# Gate 1: the outside vector A.2
# ===========================================================================

def extract_a2(draft_path):
    raw = open(draft_path, "rb").read()
    need(hashlib.sha256(raw).hexdigest() == DRAFT_SHA256,
         "draft file SHA-256 differs from the pinned one")
    lines = raw.decode("ascii").replace("\x0c", "").split("\n")
    need(lines[DRAFT_A2_FIRST_LINE - 1].startswith("A.2.  ML-KEM-1024, HKDF-SHA384, AES-256-GCM"),
         "line %d is not the A.2 heading" % DRAFT_A2_FIRST_LINE)
    need(lines[DRAFT_A3_FIRST_LINE - 1].startswith("A.3.  "),
         "line %d is not the A.3 heading" % DRAFT_A3_FIRST_LINE)

    import re
    field_re = re.compile(r"^  ([A-Za-z_][A-Za-z_ ]*): ?(.*)$")
    cont_re = re.compile(r"^ {5,}([0-9a-f]+)$")
    setup = {}
    encs = []
    exps = []
    part = "setup"
    cur = None
    for ln in lines[DRAFT_A2_FIRST_LINE:DRAFT_A3_FIRST_LINE - 1]:
        s = ln.rstrip()
        if s == "" or s.startswith("Barnes & Connolly") or s.startswith("Internet-Draft"):
            continue
        if s.startswith("A.2.1.1."):
            part = "enc"
            continue
        if s.startswith("A.2.1.2."):
            part = "exp"
            continue
        if s.startswith("A.2.1."):
            continue
        m = field_re.match(s)
        if m:
            name, val = m.group(1), m.group(2)
            if part == "enc" and name == "sequence number":
                cur = {}
                encs.append(cur)
            elif part == "exp" and name == "exporter_context":
                cur = {}
                exps.append(cur)
            elif part == "setup":
                cur = setup
            need(cur is not None, "field before its record: " + s)
            need(name not in cur, "duplicate field %s" % name)
            cur[name] = val
            cur_name = name
            continue
        m = cont_re.match(s)
        need(m is not None, "unparsed line in A.2: %r" % s)
        cur[cur_name] += m.group(1)

    for k in ("mode", "kem_id", "kdf_id", "aead_id"):
        setup[k] = int(setup[k])
    return {
        "source": {
            "file": "draft-ietf-hpke-pq-03.txt",
            "sha256": DRAFT_SHA256,
            "lines": [DRAFT_A2_FIRST_LINE, DRAFT_A3_FIRST_LINE - 1],
            "section": "Appendix A.2 ML-KEM-1024, HKDF-SHA384, AES-256-GCM",
            "status": "Internet-Draft, expires 10 May 2026, not a standard",
            "note": "values are exactly as printed (page headers and footers removed, "
                    "wrapped lines joined); info and pt are printed by the draft as hex "
                    "of ASCII hex text and are to be hex-decoded ONCE (the printed ct "
                    "is 16 bytes longer than that once-decoded pt)",
        },
        "encoding": "every value is a lowercase hex string except mode, kem_id, kdf_id, "
                    "aead_id, sequence_number and L, which are decimal integers",
        "setup": {
            "mode": setup["mode"], "kem_id": setup["kem_id"],
            "kdf_id": setup["kdf_id"], "aead_id": setup["aead_id"],
            "info": setup["info"], "ikmR": setup["ikmR"], "pkRm": setup["pkRm"],
            "skRm": setup["skRm"], "enc": setup["enc"],
            "shared_secret": setup["shared_secret"], "key": setup["key"],
            "base_nonce": setup["base_nonce"], "exporter_secret": setup["exporter_secret"],
        },
        "encryptions": [
            {"sequence_number": int(e["sequence number"]), "pt": e["pt"], "aad": e["aad"],
             "nonce": e["nonce"], "ct": e["ct"]} for e in encs],
        "exports": [
            {"exporter_context": e["exporter_context"], "L": int(e["L"]),
             "exported_value": e["exported_value"]} for e in exps],
    }


def a2_check_shape(a2):
    s = a2["setup"]
    need(s["mode"] == 0 and s["kem_id"] == 66 and s["kdf_id"] == 2 and s["aead_id"] == 2,
         "A.2 suite is not mode 0 / kem 66 (0x0042) / kdf 2 / aead 2")
    h = bytes.fromhex
    need(len(h(s["skRm"])) == 64, "skRm length")
    need(len(h(s["ikmR"])) == 64, "ikmR length")
    need(len(h(s["pkRm"])) == EK_LEN, "pkRm length")
    need(len(h(s["enc"])) == CT_LEN, "enc length")
    need(len(h(s["shared_secret"])) == 32, "shared_secret length")
    need(len(h(s["key"])) == 32, "key length")
    need(len(h(s["base_nonce"])) == 12, "base_nonce length")
    need(len(h(s["exporter_secret"])) == 48, "exporter_secret length")
    need(len(a2["encryptions"]) == 10, "A.2 has ten encryptions")
    need(len(a2["exports"]) == 5, "A.2 has five exported values")
    for i, e in enumerate(a2["encryptions"]):
        need(e["sequence_number"] == i, "sequence numbers run 0..9")
        need(len(h(e["ct"])) == len(h(e["pt"])) + 16, "ct is pt + 16 bytes (seq %d)" % i)
        need(len(h(e["nonce"])) == 12, "nonce length (seq %d)" % i)
    for e in a2["exports"]:
        need(e["L"] == 32 and len(h(e["exported_value"])) == 32, "exported value length")


# ===========================================================================
# Gate 2: reproduce A.2 from skRm on
# ===========================================================================

def reproduce_a2(a2):
    h = bytes.fromhex
    s = a2["setup"]
    sk_rm = h(s["skRm"])
    ek, dk = mlkem_keygen_internal(sk_rm[:32], sk_rm[32:])
    need_eq("A.2 pkRm (from skRm = d || z)", ek, h(s["pkRm"]))
    enc = h(s["enc"])
    shared = h(s["shared_secret"])
    ss_dec, m = mlkem_decaps(dk, enc)
    need_eq("A.2 shared_secret by decapsulation of enc", ss_dec, shared)
    ss_enc, enc_re = mlkem_encaps_internal(ek, m)
    need_eq("A.2 enc by re-encapsulation of the recovered message", enc_re, enc)
    need_eq("A.2 shared_secret by re-encapsulation", ss_enc, shared)

    info = h(s["info"])
    ks = key_schedule_base(shared, info)
    if ks["key"] != h(s["key"]):
        # diagnostic only: which reading of the printed info would fit
        alt = key_schedule_base(shared, bytes.fromhex(info.decode("ascii")))["key"] \
            if all(c in b"0123456789abcdef" for c in info) else None
        die("DIFFERENCE in A.2 key (info hex-decoded once):\n  got  %s\n  want %s\n"
            "  (a second hex decoding of info would give %s)"
            % (ks["key"].hex(), s["key"], alt.hex() if alt else "n/a"))
    need_eq("A.2 base_nonce", ks["nonce"], h(s["base_nonce"]))
    need_eq("A.2 exporter_secret", ks["exporter_secret"], h(s["exporter_secret"]))

    for e in a2["encryptions"]:
        seq = e["sequence_number"]
        nonce = bytes(a ^ b for a, b in zip(ks["nonce"], seq.to_bytes(NN, "big")))
        need_eq("A.2 nonce of sequence %d" % seq, nonce, h(e["nonce"]))
        ct, tag = aead_seal(ks["key"], nonce, h(e["aad"]), h(e["pt"]))
        need_eq("A.2 ciphertext of sequence %d" % seq, ct + tag, h(e["ct"]))
        back = aead_open(ks["key"], nonce, h(e["aad"]), ct, tag)
        need_eq("A.2 round trip of sequence %d" % seq, back, h(e["pt"]))
    for i, e in enumerate(a2["exports"]):
        got = hpke_export(ks["exporter_secret"], h(e["exporter_context"]), e["L"])
        need_eq("A.2 exported value %d" % i, got, h(e["exported_value"]))
    return ks


# ===========================================================================
# Our formats: plan section 5
# ===========================================================================

TAG_REQ = b"NDS.CREQ.v3" + bytes(5)
TAG_AGR = b"NDS.CSAL.v3" + bytes(5)
need(len(TAG_REQ) == 16 and len(TAG_AGR) == 16, "tag length")
need(TAG_REQ.hex() == "4e44532e435245512e7633" + "0000000000", "request tag bytes (5.1)")
need(TAG_AGR.hex() == "4e44532e4353414c2e7633" + "0000000000", "agreement tag bytes (5.1)")
need(SUITE_ID.hex() == "48504b4500420002" "0002", "suite_id bytes (5.1)")
need(V.hex() == "48504b452d7631", "V bytes (5.1)")

FP_LEN = 64
REQ_BODY_LEN = 16 + 1568 + 329 + 16          # 5.2: 1,929
REQ_PT_LEN = 1 + 8 + 32 + 32 + 1 + 255       # 5.3: 329
AGR_BODY_LEN = 16 + 2 * (1568 + 32 + 16)     # 5.6: 3,248
OLD_REQ_LENGTHS = (7691, 7723)               # 5.5
OLD_REQ_MAGIC = b"DNAR"                      # 5.5 / 4.3 step 2
OLD_AGR_VERSIONS = {b"\x00\x01": 3386, b"\x00\x02": 3388}   # 4.8 and Errata E6
need(REQ_BODY_LEN == 1929 and REQ_PT_LEN == 329 and AGR_BODY_LEN == 3248, "lengths of 5.2/5.3/5.6")

KIND_REQUEST = 1
KIND_ACCEPT = 2
BASE_TIME = 1791500000


def fixed(label, n):
    """Fixed test input: SHAKE-256("NDS-connect-seal-oracle-v1/" || label)[0:n]."""
    return hashlib.shake_256(b"NDS-connect-seal-oracle-v1/" + label.encode("ascii")).digest(n)


def seq_bytes(start, n=32):
    return bytes((start + i) & 0xFF for i in range(n))


def build_plaintext(kind, time, salt, answers, note=b"", n=None, note_area=None):
    """5.3. n and note_area can be overridden to build a plaintext that
    breaks a rule (the result is still sealed correctly by the caller)."""
    if n is None:
        n = len(note)
    if note_area is None:
        need(len(note) <= 255, "note too long")
        note_area = note + bytes(255 - len(note))
    need(len(note_area) == 255 and 0 <= n <= 255, "plaintext field sizes")
    pt = bytes([kind]) + time.to_bytes(8, "big") + salt + answers + bytes([n]) + note_area
    need(len(pt) == REQ_PT_LEN, "plaintext length")
    return pt


def parse_rules(pt):
    """5.3, 'Rule' column. Returns (None, fields) when every rule holds, else
    (rule_name, fields). Each refused case in the KAT breaks exactly one
    rule, so the order of testing is not part of the format."""
    kind = pt[0]
    time = int.from_bytes(pt[1:9], "big")
    salt = pt[9:41]
    answers = pt[41:73]
    n = pt[73]
    area = pt[74:329]
    f = {"kind": kind, "time": time, "salt": salt.hex(), "answers": answers.hex(),
         "note_len": n, "note_area": area.hex()}
    zero32 = bytes(32)
    if kind not in (KIND_REQUEST, KIND_ACCEPT):
        return "kind", f
    if time == 0:
        return "time_zero", f
    if salt == zero32:
        return "salt_zero", f
    if kind == KIND_REQUEST and answers != zero32:
        return "request_has_answered_salt", f
    if kind == KIND_ACCEPT and answers == zero32:
        return "acceptance_without_answered_salt", f
    if kind == KIND_ACCEPT and n != 0:
        return "acceptance_has_note", f
    if area[n:] != bytes(255 - n):
        return "note_tail_not_zero", f
    note = area[:n]
    if b"\x00" in note:
        return "note_contains_zero", f
    try:
        note.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "note_not_utf8", f
    f["note_hex"] = note.hex()
    return None, f


def req_info(tag, sender_fp, recipient_fp):
    return tag + sender_fp + recipient_fp


def agr_info(writer_fp, other_fp, for_fp):
    return TAG_AGR + writer_fp + other_fp + for_fp


# ---------------------------------------------------------------------------
# Readers (the independent open side). Results are what the plan's reader
# order of 5.4 / 4.3 and the table of 4.8 give.
# ---------------------------------------------------------------------------

def read_request(body, recipient, writer):
    """recipient, writer: identity dicts (name, fp, sk). 4.3 and 5.4."""
    if len(body) == 0:
        return {"result": "withdrawn", "step": "withdrawn"}
    if len(body) in OLD_REQ_LENGTHS and body[:4] == OLD_REQ_MAGIC:
        return {"result": "old_format", "step": "old_format"}
    if len(body) != REQ_BODY_LEN:
        return {"result": "bad_request", "step": "length"}
    if body[:16] != TAG_REQ:
        return {"result": "bad_request", "step": "tag"}
    enc = body[16:16 + 1568]
    ct = body[1584:1584 + 329]
    tag = body[1913:1929]
    info = req_info(TAG_REQ, writer["fp"], recipient["fp"])
    pt = hpke_open_once(recipient["sk"], enc, ct, tag, info)
    if pt is None:
        return {"result": "bad_request", "step": "gcm", "info": info}
    rule, fields = parse_rules(pt)
    if rule is not None:
        return {"result": "bad_request", "step": "plaintext", "rule": rule, "info": info,
                "plaintext": pt}
    return {"result": "opened", "step": "opened", "info": info, "plaintext": pt}


def agreement_other_fp(reader, writer, contact):
    """4.8 / 5.6: other_fp is the one of {own fingerprint, contact's
    fingerprint} that is not the writer. Defined only when the writer is one
    of the two."""
    need(writer["name"] in (reader["name"], contact["name"]),
         "agreement writer must be the reader or the contact")
    return contact["fp"] if writer["name"] == reader["name"] else reader["fp"]


def read_agreement(body, reader, writer, contact):
    """5.6 and the table of 4.8. Results: opened | old_packet | not_openable."""
    if len(body) >= 2 and body[:2] in OLD_AGR_VERSIONS and len(body) >= OLD_AGR_VERSIONS[body[:2]]:
        return {"result": "old_packet", "step": "old_packet"}
    if len(body) != AGR_BODY_LEN:
        return {"result": "not_openable", "step": "length"}
    if body[:16] != TAG_AGR:
        return {"result": "not_openable", "step": "tag"}
    other = agreement_other_fp(reader, writer, contact)
    info = agr_info(writer["fp"], other, reader["fp"])
    if reader["name"] == writer["name"]:
        o = 16                      # first seal: the writer's own
    else:
        o = 1632                    # second seal: the other party's
    enc = body[o:o + 1568]
    ct = body[o + 1568:o + 1568 + 32]
    tag = body[o + 1600:o + 1616]
    pt = hpke_open_once(reader["sk"], enc, ct, tag, info)
    if pt is None:
        return {"result": "not_openable", "step": "gcm", "info": info}
    if pt == bytes(32):
        return {"result": "not_openable", "step": "plaintext", "rule": "salt_zero",
                "info": info, "plaintext": pt}
    return {"result": "opened", "step": "opened", "info": info, "plaintext": pt}


# ===========================================================================
# Identities
# ===========================================================================

def make_identity(name, fp_byte):
    seed = fixed("mlkem-seed/" + name, 64)
    ek, dk = mlkem_keygen_internal(seed[:32], seed[32:])
    return {"name": name, "fp": bytes([fp_byte]) * FP_LEN, "seed": seed, "pk": ek, "sk": dk}


def build_identities():
    ids = {}
    # A and B are the identities of the check values of 5.4 and 5.6 (64 x 0x11, 64 x 0x22)
    ids["A"] = make_identity("A", 0x11)
    ids["B"] = make_identity("B", 0x22)
    ids["X"] = make_identity("X", 0x33)    # a third person: contact of B, the copier
    ids["C"] = make_identity("C", 0x44)    # a fourth person: a wrong recipient
    # a second ML-KEM-1024 key pair of B with another seed: stand-in for the
    # round-3 key of the same sizes (see the "stand_in" note in the meta)
    sd = fixed("mlkem-seed/B-round3-stand-in", 64)
    ek, dk = mlkem_keygen_internal(sd[:32], sd[32:])
    ids["B_r3"] = {"name": "B_r3", "fp": ids["B"]["fp"], "seed": sd, "pk": ek, "sk": dk}
    return ids


# ===========================================================================
# Gate 3: the check values of plan 5.4 and 5.6
# ===========================================================================

PLAN_CHECK = {
    "request": {
        "key": "4318d133ecf6a55ba3bfa548ec75ea379f94a6c3aabf85701e9e22d95691bb46",
        "nonce": "e478a9d68bab378d1ac5d779",
        "gcm_tag": "71f7c559ec592931e97022f70504737d",
        "sha3_256_ct_tag": "9a26888bbb7b2df5ec0139d08556049b6f38c353750d3f767847ee19bec53bc8",
    },
    "acceptance": {
        "key": "2a69aeedb704ecd564ac4036a2956658cb5972fca2bc959da123935c10ab769d",
        "nonce": "4c46b37c783e72c02ab247ec",
        "gcm_tag": "75f8b8329b1698460205f5df89eff172",
        "sha3_256_ct_tag": "0a3b5fdf83d448451bbd1550e845877055757452320d6dd198a579175227b174",
    },
    "agreement_writer_seal": {
        "key": "b3ce5dd9aba9927b7e8a2d0a272d8e2339ddc11542346e24d64803561520ff94",
        "nonce": "7dbf954b49b5f1a3cd399132",
        "gcm_tag": "af55cb38d17629551b01416445290a00",
        "sha3_256_ct_tag": "92be1bb0a08193b151c3b31501c08519f7974c720054b25c8da966d42c5abee2",
    },
    "agreement_other_seal": {
        "key": "c8d48d3f8d9ac5afe153cd1ceaae509446d429e06d70f73dc489276b01f8574f",
        "nonce": "77f562266e9c34e63c1fc1f7",
        "gcm_tag": "50ce5898c206fc448cf68cdc553cd55b",
        "sha3_256_ct_tag": "b459c6cebb6785bb6c8a7590c56cb920c4d5dfcf880c66d92a9f11a4de9986b3",
    },
}
HMAC_INPUT_LENGTHS_REQUEST = {"psk_id_hash": 28, "info_hash": 170, "context": 97,
                              "secret": 23, "key": 120, "base_nonce": 127}   # 5.4


def check_values(ss_a2):
    """ss = the shared_secret of A.2, A = 64 x 0x11, B = 64 x 0x22, time
    1791500000 (plan 5.4, 5.6)."""
    fp_a = bytes([0x11]) * FP_LEN
    fp_b = bytes([0x22]) * FP_LEN
    salt = seq_bytes(0)
    answered = seq_bytes(0x20)
    out = {}

    def one(name, info, pt):
        ks = key_schedule_base(ss_a2, info)
        ct, tag = aead_seal(ks["key"], ks["nonce"], b"", pt)
        digest = hashlib.sha3_256(ct + tag).hexdigest()
        want = PLAN_CHECK[name]
        need_eq("plan check value %s key" % name, ks["key"].hex(), want["key"])
        need_eq("plan check value %s nonce" % name, ks["nonce"].hex(), want["nonce"])
        need_eq("plan check value %s gcm_tag" % name, tag.hex(), want["gcm_tag"])
        need_eq("plan check value %s SHA3-256(ct||gcm_tag)" % name, digest, want["sha3_256_ct_tag"])
        out[name] = {
            "shared_secret": ss_a2.hex(), "info": info.hex(), "plaintext": pt.hex(),
            "psk_id_hash": ks["psk_id_hash"].hex(), "info_hash": ks["info_hash"].hex(),
            "context": ks["context"].hex(), "secret": ks["secret"].hex(),
            "key": ks["key"].hex(), "nonce": ks["nonce"].hex(),
            "ct": ct.hex(), "gcm_tag": tag.hex(), "sha3_256_ct_tag": digest,
            "hmac_input_lengths": ks["input_lengths"],
        }
        return ks

    ks = one("request", req_info(TAG_REQ, fp_a, fp_b),
             build_plaintext(KIND_REQUEST, BASE_TIME, salt, bytes(32), b"hello"))
    need_eq("HMAC input lengths of 5.4", ks["input_lengths"], HMAC_INPUT_LENGTHS_REQUEST)
    one("acceptance", req_info(TAG_REQ, fp_b, fp_a),
        build_plaintext(KIND_ACCEPT, BASE_TIME, salt, answered))
    ks = one("agreement_writer_seal", agr_info(fp_a, fp_b, fp_a), salt)
    need_eq("info_hash input length of 5.6", ks["input_lengths"]["info_hash"], 234)
    one("agreement_other_seal", agr_info(fp_a, fp_b, fp_b), salt)
    return out


# ===========================================================================
# The KAT
# ===========================================================================

def hx(b):
    return b.hex()


class Kat:
    def __init__(self, ids):
        self.ids = ids
        self.req_cases = []
        self.agr_cases = []
        self.by_name = {}

    # ---- request helpers ----------------------------------------------------

    def seal_request(self, label, key_to, info_sender, info_recipient, pt, tag=TAG_REQ):
        m = fixed("kem/" + label, 32)
        s = hpke_seal_once(self.ids[key_to]["pk"], req_info(tag, info_sender["fp"],
                                                            info_recipient["fp"]), pt, m)
        body = tag + s["enc"] + s["ct"] + s["gcm_tag"]
        need(len(body) == REQ_BODY_LEN, "request body length")
        build = {
            "recipient_key_of": key_to,
            "recipient_pk_length": len(self.ids[key_to]["pk"]),
            "tag": hx(tag),
            "info_sender": info_sender["name"], "info_recipient": info_recipient["name"],
            "info": hx(req_info(tag, info_sender["fp"], info_recipient["fp"])),
            "kem_randomness_m": hx(m), "kem_shared_secret": hx(s["ss"]),
            "plaintext": hx(pt), "key": hx(s["ks"]["key"]), "nonce": hx(s["ks"]["nonce"]),
            "ct": hx(s["ct"]), "gcm_tag": hx(s["gcm_tag"]),
        }
        return body, build

    def add_request(self, name, group, why, body, recipient, writer, expect_result,
                    expect_step, rule=None, twin=None, build=None, mutation=None,
                    strict_only=False):
        r = read_request(body, self.ids[recipient], self.ids[writer])
        need(r["result"] == expect_result and r["step"] == expect_step
             and (rule is None or r.get("rule") == rule),
             "request case %s: oracle reader says %s/%s/%s, intended %s/%s/%s"
             % (name, r["result"], r["step"], r.get("rule"), expect_result, expect_step, rule))
        need(name not in self.by_name, "duplicate case name " + name)
        c = {
            "name": name, "group": group, "description": why,
            "body": hx(body), "length": len(body),
            "open": {"recipient": recipient, "recipient_fp": hx(self.ids[recipient]["fp"]),
                     "writer": writer, "writer_fp": hx(self.ids[writer]["fp"])},
            "expected_info": hx(r["info"]) if "info" in r else "",
            "expect": {"result": expect_result, "step": expect_step},
            "twin": twin,
        }
        if rule is not None:
            c["expect"]["rule"] = rule
        if strict_only:
            c["strict_utf8_only"] = True
        if expect_result == "opened":
            _, f = parse_rules(r["plaintext"])
            c["expect"]["plaintext"] = hx(r["plaintext"])
            c["expect"]["fields"] = {"kind": f["kind"], "time": f["time"], "salt": f["salt"],
                                     "answers": f["answers"], "note_len": f["note_len"],
                                     "note": f["note_hex"]}
        c["build"] = build
        c["mutation"] = mutation
        self.req_cases.append(c)
        self.by_name[name] = ("req", c, body)
        return body

    def req_mutation(self, name, group, why, base, op, recipient, writer, step, offset=None,
                     bit=0, newlen=None):
        _, bc, bbody = self.by_name[base]
        b = bytearray(bbody)
        if op == "flip_bit":
            b[offset] ^= (1 << bit)
            mut = {"from": base, "op": op, "offset": offset, "bit": bit}
        elif op == "truncate":
            b = b[:newlen]
            mut = {"from": base, "op": op, "new_length": newlen}
        elif op == "append_zero_byte":
            b = b + bytes(1)
            mut = {"from": base, "op": op}
        else:
            die("mutation op")
        return self.add_request(name, group, why, bytes(b), recipient, writer,
                                "bad_request", step, twin=base, mutation=mut)

    # ---- agreement helpers --------------------------------------------------

    def seal_agreement(self, label, writer, other, key_for_first, key_for_second,
                       info_for_first, info_for_second, salt,
                       info_writer=None, info_other=None):
        """Two independent seals (5.6). key_for_*: identity name whose ML-KEM
        key the seal is encapsulated to; info_for_*: identity named as 'for_fp'
        in info. info_writer/info_other override the names inside info."""
        iw = self.ids[info_writer or writer]
        io = self.ids[info_other or other]
        seals = []
        parts = []
        for pos, (kk, ff) in enumerate(((key_for_first, info_for_first),
                                        (key_for_second, info_for_second))):
            m = fixed("kem/%s/seal%d" % (label, pos + 1), 32)
            info = agr_info(iw["fp"], io["fp"], self.ids[ff]["fp"])
            s = hpke_seal_once(self.ids[kk]["pk"], info, salt, m)
            parts.append(s["enc"] + s["ct"] + s["gcm_tag"])
            seals.append({
                "position": pos + 1, "recipient_key_of": kk, "info_for": ff,
                "info": hx(info), "kem_randomness_m": hx(m), "kem_shared_secret": hx(s["ss"]),
                "plaintext": hx(salt), "key": hx(s["ks"]["key"]), "nonce": hx(s["ks"]["nonce"]),
                "ct": hx(s["ct"]), "gcm_tag": hx(s["gcm_tag"]),
            })
        body = TAG_AGR + parts[0] + parts[1]
        need(len(body) == AGR_BODY_LEN, "agreement body length")
        return body, {"tag": hx(TAG_AGR), "info_writer": info_writer or writer,
                      "info_other": info_other or other, "seals": seals}

    def add_agreement(self, name, group, why, body, reader, writer, contact, expect_result,
                      expect_step, rule=None, twin=None, build=None, mutation=None):
        r = read_agreement(body, self.ids[reader], self.ids[writer], self.ids[contact])
        need(r["result"] == expect_result and r["step"] == expect_step
             and (rule is None or r.get("rule") == rule),
             "agreement case %s: oracle reader says %s/%s/%s, intended %s/%s/%s"
             % (name, r["result"], r["step"], r.get("rule"), expect_result, expect_step, rule))
        need(name not in self.by_name, "duplicate case name " + name)
        c = {
            "name": name, "group": group, "description": why,
            "body": hx(body), "length": len(body),
            "open": {"reader": reader, "reader_fp": hx(self.ids[reader]["fp"]),
                     "writer": writer, "writer_fp": hx(self.ids[writer]["fp"]),
                     "contact": contact, "contact_fp": hx(self.ids[contact]["fp"]),
                     "seal_position": 1 if reader == writer else 2},
            "expected_info": hx(r["info"]) if "info" in r else "",
            "expect": {"result": expect_result, "step": expect_step},
            "twin": twin,
        }
        if rule is not None:
            c["expect"]["rule"] = rule
        if expect_result == "opened":
            c["expect"]["salt"] = hx(r["plaintext"])
        c["build"] = build
        c["mutation"] = mutation
        self.agr_cases.append(c)
        self.by_name[name] = ("agr", c, body)
        return body

    def agr_mutation(self, name, group, why, base, op, reader, writer, contact, result, step,
                     offset=None, bit=0, newlen=None, twin=None, fill=None):
        _, bc, bbody = self.by_name[base]
        b = bytearray(bbody)
        if op == "flip_bit":
            b[offset] ^= (1 << bit)
            mut = {"from": base, "op": op, "offset": offset, "bit": bit}
        elif op == "truncate":
            b = b[:newlen]
            mut = {"from": base, "op": op, "new_length": newlen}
        elif op == "append_zero_byte":
            b = b + bytes(1)
            mut = {"from": base, "op": op}
        elif op == "replace_range":
            # fill = (other_case, offset, length): bytes of that case copied over the same range
            oc, off, ln = fill
            _, _c, obody = self.by_name[oc]
            b[off:off + ln] = obody[off:off + ln]
            mut = {"from": base, "op": op, "offset": off, "length": ln, "bytes_from": oc}
        elif op == "unchanged":
            mut = {"from": base, "op": op,
                   "description": "body identical to the base case; only who reads it "
                                  "(reader, writer, contact) differs"}
        elif op == "swap_seals":
            b = bytearray(bbody[:16] + bbody[1632:3248] + bbody[16:1632])
            mut = {"from": base, "op": op,
                   "description": "seal 1 (offset 16, 1616 bytes) and seal 2 (offset 1632, "
                                  "1616 bytes) exchanged, tag kept"}
        else:
            die("agreement mutation op")
        return self.add_agreement(name, group, why, bytes(b), reader, writer, contact,
                                  result, step, twin=twin or base, mutation=mut)


def build_kat(ids, ss_a2, cv):
    K_ = Kat(ids)
    A, B, X, C = ids["A"], ids["B"], ids["X"], ids["C"]
    salt = seq_bytes(0)
    ans = seq_bytes(0x20)
    zero32 = bytes(32)

    # ================== request: valid, one per shape ========================
    def valid_req(name, why, sender, rcpt, pt):
        body, build = K_.seal_request(name, rcpt, ids[sender], ids[rcpt], pt)
        K_.add_request(name, "valid", why, body, rcpt, sender, "opened", "opened", build=build)

    valid_req("req_A_to_B_hello", "request, note 'hello' (the plan 5.4 shapes; fresh KEM randomness)",
              "A", "B", build_plaintext(1, BASE_TIME, salt, zero32, b"hello"))
    valid_req("req_note_len_0", "request, empty note", "A", "B",
              build_plaintext(1, BASE_TIME + 1, salt, zero32, b""))
    valid_req("req_note_len_1", "request, one-byte note 'a'", "A", "B",
              build_plaintext(1, BASE_TIME + 2, salt, zero32, b"a"))
    valid_req("req_note_len_255_multibyte",
              "request, 255-byte note of 127 x U+00E9 (2 bytes) + 'a', ends on a character boundary",
              "A", "B", build_plaintext(1, BASE_TIME + 3, salt, zero32, ("\u00e9" * 127 + "a").encode()))
    valid_req("req_note_multibyte_mixed",
              "request, note with 3-byte and 4-byte characters",
              "A", "B", build_plaintext(1, BASE_TIME + 4, salt, zero32,
                                        "\u65e5\u672c\u8a9e \U0001F600 ok".encode()))
    valid_req("req_note_text_is_acceptance_text",
              "a REQUEST whose note is exactly 'Contact request accepted' stays a request (defect D-1): "
              "the kind byte decides, not the text",
              "A", "B", build_plaintext(1, BASE_TIME + 5, salt, zero32, b"Contact request accepted"))
    valid_req("acc_B_to_A", "acceptance from B to A, answers the request salt, no note",
              "B", "A", build_plaintext(2, BASE_TIME, salt, ans))
    valid_req("req_C_to_A", "request from C to A (third pair)", "C", "A",
              build_plaintext(1, BASE_TIME + 6, seq_bytes(0x40), zero32, b"hi"))

    base = "req_A_to_B_hello"
    note1 = "req_note_len_1"
    acc = "acc_B_to_A"

    # ================== request: binding (right key, one wrong thing) ========
    _, bc, bbody = K_.by_name[base]
    K_.add_request("req_copied_under_other_writer", "binding",
                   "the unchanged body of A to B, inside a record whose writer is X: info is "
                   "computed with writer X, the body was made with writer A",
                   bbody, "B", "X", "bad_request", "gcm", twin=base)
    K_.add_request("req_wrong_recipient_key", "binding",
                   "the unchanged body of A to B opened by C with C's own key and C's own fingerprint: "
                   "the KEM ciphertext is for another key (implicit rejection)",
                   bbody, "C", "A", "bad_request", "gcm", twin=base)
    pt_b = build_plaintext(1, BASE_TIME, salt, zero32, b"hello")
    body, build = K_.seal_request("req_info_names_other_recipient", "B", A, C, pt_b)
    K_.add_request("req_info_names_other_recipient", "binding",
                   "sealed to B's real key, but info names recipient C: only the recipient part of info "
                   "differs from what B derives, so only the binding can refuse it",
                   body, "B", "A", "bad_request", "gcm", twin=base, build=build)
    body, build = K_.seal_request("req_info_names_other_writer", "B", X, B, pt_b)
    K_.add_request("req_info_names_other_writer", "binding",
                   "sealed to B's real key, but info names sender X while the record's writer is A: "
                   "only the sender part of info differs",
                   body, "B", "A", "bad_request", "gcm", twin=base, build=build)
    body, build = K_.seal_request("req_sealed_to_standin_key", "B_r3", A, B, pt_b)
    K_.add_request("req_sealed_to_standin_key", "binding",
                   "info is right but the KEM ciphertext is for ANOTHER ML-KEM-1024 key of the same sizes "
                   "(stand-in for the round-3 key, which has the same lengths so a mix-up is not caught by "
                   "size); B opens with its real ML-KEM key",
                   body, "B", "A", "bad_request", "gcm", twin=base, build=build)

    # ================== request: fields changed (bit flips, lengths, tag) ====
    R = K_.req_mutation
    R("req_flip_tag_first_bit", "field", "bit 0 of byte 0 of the tag flipped", base, "flip_bit",
      "B", "A", "tag", offset=0)
    R("req_flip_tag_last_byte", "field", "bit 3 of byte 15 of the tag flipped", base, "flip_bit",
      "B", "A", "tag", offset=15, bit=3)
    R("req_flip_enc_first", "field", "bit 0 of the first byte of enc flipped (decapsulation still "
      "returns a secret, so the refusal shows at the GCM step)", base, "flip_bit", "B", "A", "gcm",
      offset=16)
    R("req_flip_enc_middle", "field", "bit 5 of enc byte 784 flipped", base, "flip_bit", "B", "A",
      "gcm", offset=16 + 784, bit=5)
    R("req_flip_enc_last", "field", "bit 7 of the last byte of enc flipped", base, "flip_bit", "B",
      "A", "gcm", offset=1583, bit=7)
    R("req_flip_ct_first", "field", "bit 0 of the first ciphertext byte flipped", base, "flip_bit",
      "B", "A", "gcm", offset=1584)
    R("req_flip_ct_last", "field", "bit 4 of the last ciphertext byte flipped", base, "flip_bit",
      "B", "A", "gcm", offset=1584 + 328, bit=4)
    R("req_flip_gcm_tag_first", "field", "bit 0 of the first GCM tag byte flipped", base, "flip_bit",
      "B", "A", "gcm", offset=1913)
    R("req_flip_gcm_tag_last", "field", "bit 7 of the last byte of the body flipped", base,
      "flip_bit", "B", "A", "gcm", offset=1928, bit=7)
    R("req_length_minus_1", "field", "last byte removed: 1,928 bytes", base, "truncate", "B", "A",
      "length", newlen=1928)
    R("req_length_plus_1", "field", "one zero byte appended: 1,930 bytes", base, "append_zero_byte",
      "B", "A", "length")
    R("req_length_1_byte", "field", "only the first byte of the body", base, "truncate", "B", "A",
      "length", newlen=1)

    # the other tag, right length: the agreement tag on a request body
    b = bytearray(bbody)
    b[:16] = TAG_AGR
    K_.add_request("req_tag_is_agreement_tag", "field",
                   "the salt agreement tag NDS.CSAL.v3 in place of the request tag, rest unchanged",
                   bytes(b), "B", "A", "bad_request", "tag", twin=base,
                   mutation={"from": base, "op": "replace_range", "offset": 0, "length": 16,
                             "with_hex": hx(TAG_AGR)})
    K_.add_request("req_all_zero_1929", "field", "1,929 zero bytes", bytes(1929), "B", "A",
                   "bad_request", "tag", twin=base, mutation={"op": "zero_body", "length": 1929})
    junk = TAG_REQ + fixed("junk-body", 1929 - 16)
    K_.add_request("req_right_shape_junk", "field",
                   "right length and right tag, the rest fixed pseudo-random bytes: costs one "
                   "decapsulation, refused at the GCM step", junk, "B", "A", "bad_request", "gcm",
                   twin=base, mutation={"op": "tag_then_fixed_bytes", "label": "junk-body"})

    # ================== request: old formats, withdrawn ======================
    def old_body(n, label):
        return OLD_REQ_MAGIC + fixed("old/" + label, n - 4)

    for nm, n, desc in (
            ("old_v1_request_shape", 7691, "synthetic old-format request, version 1 length 7,691"),
            ("old_v2_request_shape", 7723, "synthetic old-format request, version 2 length 7,723 (with salt)"),
            ("old_v1_acceptance_shape", 7691, "synthetic old-format acceptance, version 1 length 7,691"),
            ("old_v2_acceptance_shape", 7723, "synthetic old-format acceptance, version 2 length 7,723")):
        K_.add_request(nm, "old_format",
                       desc + ". The reader classifies by length and the first four bytes 'DNAR' only; "
                       "the C test builds real old bodies with the old codec (T-4) and uses these for the "
                       "classification contract. Never opened.",
                       old_body(n, nm), "B", "A", "old_format", "old_format", twin=None,
                       mutation={"op": "magic_then_fixed_bytes", "label": "old/" + nm, "length": n})
    ob = old_body(7691, "old_v1_request_shape")
    K_.add_request("old_len_7691_wrong_magic", "old_format",
                   "length 7,691 but the first byte is not 'D': not the old format, and not 1,929 either",
                   bytes([ob[0] ^ 1]) + ob[1:], "B", "A", "bad_request", "length",
                   twin="old_v1_request_shape",
                   mutation={"from": "old_v1_request_shape", "op": "flip_bit", "offset": 0, "bit": 0})
    K_.add_request("old_magic_wrong_length_7692", "old_format",
                   "'DNAR' first but 7,692 bytes: not a known old length",
                   old_body(7692, "x7692"), "B", "A", "bad_request", "length", twin="old_v1_request_shape",
                   mutation={"op": "magic_then_fixed_bytes", "label": "old/x7692", "length": 7692})
    K_.add_request("old_magic_wrong_length_7722", "old_format",
                   "'DNAR' first but 7,722 bytes", old_body(7722, "x7722"), "B", "A", "bad_request",
                   "length", twin="old_v2_request_shape",
                   mutation={"op": "magic_then_fixed_bytes", "label": "old/x7722", "length": 7722})
    K_.add_request("old_magic_at_new_length_1929", "old_format",
                   "'DNAR' first and 1,929 bytes: four given bytes can occur in a body by chance; the "
                   "length decides, so this is not the old format; refused at the tag",
                   OLD_REQ_MAGIC + fixed("old/x1929", 1925), "B", "A", "bad_request", "tag",
                   twin=base,
                   mutation={"op": "magic_then_fixed_bytes", "label": "old/x1929", "length": 1929})
    K_.add_request("withdrawn_empty_body", "withdrawn",
                   "an empty body is a withdrawal (4.3 step 1), counted, never opened",
                   b"", "B", "A", "withdrawn", "withdrawn", twin=None)

    # ================== request: every rule of 5.3 broken, sealed correctly ==
    def rule_case(name, twin, why, rule, pt, sender="A", rcpt="B", strict=False):
        body, build = K_.seal_request(name, rcpt, ids[sender], ids[rcpt], pt)
        K_.add_request(name, "plaintext_rule", why, body, rcpt, sender, "bad_request", "plaintext",
                       rule=rule, twin=twin, build=build, strict_only=strict)

    t = BASE_TIME
    rule_case("rule_kind_0", base, "kind byte 0x00", "kind", build_plaintext(0, t, salt, zero32, b"hello"))
    rule_case("rule_kind_3", base, "kind byte 0x03", "kind", build_plaintext(3, t, salt, zero32, b"hello"))
    rule_case("rule_kind_255", base, "kind byte 0xff", "kind", build_plaintext(255, t, salt, zero32, b"hello"))
    rule_case("rule_time_zero", base, "time 0", "time_zero", build_plaintext(1, 0, salt, zero32, b"hello"))
    rule_case("rule_salt_zero_request", base, "request with an all-zero salt", "salt_zero",
              build_plaintext(1, t, zero32, zero32, b"hello"))
    rule_case("rule_salt_zero_acceptance", acc, "acceptance with an all-zero salt", "salt_zero",
              build_plaintext(2, t, zero32, ans), sender="B", rcpt="A")
    rule_case("rule_request_has_answered_salt", base, "request (kind 1) carrying a non-zero answered salt",
              "request_has_answered_salt", build_plaintext(1, t, salt, ans, b"hello"))
    rule_case("rule_acceptance_answered_zero", acc, "acceptance (kind 2) with an all-zero answered salt",
              "acceptance_without_answered_salt", build_plaintext(2, t, salt, zero32),
              sender="B", rcpt="A")
    rule_case("rule_acceptance_has_note", acc, "acceptance (kind 2) with note length 1 and note 'a'",
              "acceptance_has_note", build_plaintext(2, t, salt, ans, b"a"), sender="B", rcpt="A")
    rule_case("rule_note_tail_not_zero", note1,
              "note length 1, note 'a', but a non-zero byte at note offset 5 (every byte from n on must be 0)",
              "note_tail_not_zero",
              build_plaintext(1, t, salt, zero32, n=1, note_area=b"a" + bytes(4) + b"\x01" + bytes(249)))
    rule_case("rule_acceptance_note_area_not_zero", acc,
              "acceptance, note length 0, but the first note byte is non-zero",
              "note_tail_not_zero",
              build_plaintext(2, t, salt, ans, n=0, note_area=b"\x01" + bytes(254)), sender="B", rcpt="A")
    rule_case("rule_note_contains_zero", note1, "note length 3, note 'a' 00 'b'", "note_contains_zero",
              build_plaintext(1, t, salt, zero32, n=3, note_area=b"a\x00b" + bytes(252)))
    rule_case("rule_note_not_utf8_ff", note1, "note length 1, the byte 0xff (never valid in UTF-8)",
              "note_not_utf8", build_plaintext(1, t, salt, zero32, n=1, note_area=b"\xff" + bytes(254)))
    rule_case("rule_note_not_utf8_lone_continuation", note1,
              "note length 1, the byte 0x80 (a continuation byte with no lead byte)", "note_not_utf8",
              build_plaintext(1, t, salt, zero32, n=1, note_area=b"\x80" + bytes(254)))
    rule_case("rule_note_not_utf8_truncated_char", note1,
              "note length 2, bytes e2 82: the first two bytes of the three-byte U+20AC, cut by n",
              "note_not_utf8",
              build_plaintext(1, t, salt, zero32, n=2, note_area=b"\xe2\x82" + bytes(253)))
    rule_case("rule_note_not_utf8_overlong", note1,
              "note length 2, bytes c0 af (overlong form of '/'); refused by a strict UTF-8 decoder "
              "(RFC 3629), which the plan does not pin: see strict_utf8_only",
              "note_not_utf8", build_plaintext(1, t, salt, zero32, n=2, note_area=b"\xc0\xaf" + bytes(253)),
              strict=True)
    rule_case("rule_note_not_utf8_surrogate", note1,
              "note length 3, bytes ed a0 80 (UTF-8 form of the surrogate U+D800); strict_utf8_only",
              "note_not_utf8", build_plaintext(1, t, salt, zero32, n=3, note_area=b"\xed\xa0\x80" + bytes(252)),
              strict=True)
    rule_case("rule_note_not_utf8_above_10ffff", note1,
              "note length 4, bytes f4 90 80 80 (U+110000); strict_utf8_only", "note_not_utf8",
              build_plaintext(1, t, salt, zero32, n=4, note_area=b"\xf4\x90\x80\x80" + bytes(251)),
              strict=True)

    # ================== agreement: valid ======================================
    def valid_agr(name, why, writer, other, sal):
        body, build = K_.seal_agreement(name, writer, other, writer, other, writer, other, sal)
        K_.add_agreement(name + "_read_by_writer", "valid", why + "; read by the writer (seal 1)",
                         body, writer, writer, other, "opened", "opened", build=build)
        K_.add_agreement(name + "_read_by_other", "valid", why + "; read by the other party (seal 2)",
                         body, other, writer, writer, "opened", "opened", build=build)
        K_.by_name[name] = K_.by_name[name + "_read_by_writer"]   # base body for mutations
        return body

    ab = valid_agr("agr_AB", "record of A for the pair A and B, salt 00..1f", "A", "B", seq_bytes(0))
    ba = valid_agr("agr_BA", "record of B for the pair A and B, salt 20..3f", "B", "A", seq_bytes(0x20))
    xb = valid_agr("agr_XB", "record of X for the pair X and B (X is a contact of B), salt 40..5f",
                   "X", "B", seq_bytes(0x40))

    # ================== agreement: the copy attack (T15) =====================
    ab_name, xb_name = "agr_AB", "agr_XB"
    G = K_.agr_mutation
    G("agr_copy_seal2_into_X_record", "binding",
      "X's own record for the pair X and B, with B's seal (position 2) replaced by B's seal out of the "
      "record of A and B (the attack of plan 4.8). B reads it as the record of writer X, contact X.",
      xb_name, "replace_range", "B", "X", "X", "not_openable", "gcm",
      fill=(ab_name, 1632, 1616), twin="agr_XB_read_by_other")
    G("agr_whole_record_copied_under_X", "binding",
      "the whole body of A's record for A and B placed in a record whose writer is X; B reads it as "
      "writer X, contact X",
      ab_name, "unchanged", "B", "X", "X", "not_openable", "gcm",
      twin="agr_XB_read_by_other")
    G("agr_wrong_reader_X", "binding",
      "the genuine record of A for A and B read by X (a contact of A) with X's own key: the seal "
      "for B is for another key and another for_fp",
      ab_name, "unchanged", "X", "A", "A", "not_openable", "gcm",
      twin="agr_AB_read_by_other")

    body, build = K_.seal_agreement("agr_info_names_other_writer", "A", "B", "A", "B", "A", "B",
                                    seq_bytes(0), info_writer="X")
    K_.add_agreement("agr_info_names_other_writer", "binding",
                     "both seals made with the right keys, but info names writer X while the record's "
                     "writer is A: only the writer part of info differs; B reads it as writer A",
                     body, "B", "A", "A", "not_openable", "gcm", twin="agr_AB_read_by_other", build=build)
    body, build = K_.seal_agreement("agr_seal2_info_for_A", "A", "B", "A", "B", "A", "A", seq_bytes(0))
    K_.add_agreement("agr_seal2_info_for_A", "binding",
                     "seal 2 is encapsulated to B's key but its info names for_fp A: only the for_fp part "
                     "differs; B reads seal 2",
                     body, "B", "A", "A", "not_openable", "gcm", twin="agr_AB_read_by_other", build=build)
    body, build = K_.seal_agreement("agr_seal2_to_standin_key", "A", "B", "A", "B_r3", "A", "B", seq_bytes(0))
    K_.add_agreement("agr_seal2_to_standin_key", "binding",
                     "seal 2 has the right info but is encapsulated to the stand-in key of the same sizes "
                     "(round-3 stand-in); B opens with its real ML-KEM key",
                     body, "B", "A", "A", "not_openable", "gcm", twin="agr_AB_read_by_other", build=build)
    G("agr_seals_swapped_read_by_other", "binding",
      "seal 1 and seal 2 exchanged; B reads position 2, which now holds the writer's seal",
      ab_name, "swap_seals", "B", "A", "A", "not_openable", "gcm", twin="agr_AB_read_by_other")
    G("agr_seals_swapped_read_by_writer", "binding",
      "seal 1 and seal 2 exchanged; A reads position 1, which now holds B's seal",
      ab_name, "swap_seals", "A", "A", "B", "not_openable", "gcm", twin="agr_AB_read_by_writer")

    zero_body, build = K_.seal_agreement("agr_zero_salt", "A", "B", "A", "B", "A", "B", zero32)
    K_.add_agreement("agr_zero_salt", "plaintext_rule",
                     "both seals correct but the sealed salt is all zero (refused in both directions); "
                     "B reads seal 2: decrypts, then refused by the rule",
                     zero_body, "B", "A", "A", "not_openable", "plaintext", rule="salt_zero",
                     twin="agr_AB_read_by_other", build=build)

    # ================== agreement: fields changed =============================
    G("agr_flip_tag", "field", "bit 0 of byte 0 of the tag flipped", ab_name, "flip_bit", "B", "A", "A",
      "not_openable", "tag", offset=0, twin="agr_AB_read_by_other")
    b = bytearray(K_.by_name[ab_name][2])
    b[:16] = TAG_REQ
    K_.add_agreement("agr_tag_is_request_tag", "field", "the request tag NDS.CREQ.v3 in place of the "
                     "agreement tag", bytes(b), "B", "A", "A", "not_openable", "tag",
                     twin="agr_AB_read_by_other",
                     mutation={"from": ab_name, "op": "replace_range", "offset": 0, "length": 16,
                               "with_hex": hx(TAG_REQ)})
    G("agr_length_minus_1", "field", "last byte removed: 3,247 bytes", ab_name, "truncate", "B", "A", "A",
      "not_openable", "length", newlen=3247, twin="agr_AB_read_by_other")
    G("agr_length_plus_1", "field", "one zero byte appended: 3,249 bytes", ab_name, "append_zero_byte",
      "B", "A", "A", "not_openable", "length", twin="agr_AB_read_by_other")
    K_.add_agreement("agr_request_body_given", "field", "a 1,929-byte request body given to the agreement "
                     "reader", K_.by_name[base][2], "B", "A", "A", "not_openable", "length",
                     twin="agr_AB_read_by_other", mutation={"op": "body_of_case", "case": base})
    # flips in the seal B reads (position 2): refused for B
    G("agr_flip_seal2_enc", "field", "bit 0 of the first byte of seal 2's enc flipped; B reads seal 2",
      ab_name, "flip_bit", "B", "A", "A", "not_openable", "gcm", offset=1632, twin="agr_AB_read_by_other")
    G("agr_flip_seal2_enc_middle", "field", "bit 2 of seal 2's enc byte 800 flipped",
      ab_name, "flip_bit", "B", "A", "A", "not_openable", "gcm", offset=1632 + 800, bit=2,
      twin="agr_AB_read_by_other")
    G("agr_flip_seal2_ct", "field", "bit 0 of the first encrypted salt byte of seal 2 flipped",
      ab_name, "flip_bit", "B", "A", "A", "not_openable", "gcm", offset=3200, twin="agr_AB_read_by_other")
    G("agr_flip_seal2_gcm_tag", "field", "bit 7 of the last byte of the body flipped",
      ab_name, "flip_bit", "B", "A", "A", "not_openable", "gcm", offset=3247, bit=7,
      twin="agr_AB_read_by_other")
    # flips in the seal B does NOT read: still opens for B, refused for A
    for nm, off, bit, what in (("agr_flip_seal1_enc", 16, 0, "enc"),
                               ("agr_flip_seal1_ct", 1584, 0, "encrypted salt"),
                               ("agr_flip_seal1_gcm_tag", 1631, 7, "GCM tag")):
        G(nm + "_still_opens_for_other", "field",
          "bit %d of byte %d (seal 1 %s) flipped; B reads seal 2 only, so it still opens" % (bit, off, what),
          ab_name, "flip_bit", "B", "A", "A", "opened", "opened", offset=off, bit=bit,
          twin="agr_AB_read_by_other")
        G(nm + "_refused_for_writer", "field",
          "the same flip; A reads seal 1, so it is refused", ab_name, "flip_bit", "A", "A", "B",
          "not_openable", "gcm", offset=off, bit=bit, twin="agr_AB_read_by_writer")
    G("agr_flip_seal2_still_opens_for_writer", "field",
      "bit 0 of the first byte of seal 2's enc flipped; A reads seal 1 only, so it still opens",
      ab_name, "flip_bit", "A", "A", "B", "opened", "opened", offset=1632, twin="agr_AB_read_by_writer")

    # ================== agreement: old packets and near misses ===============
    def old_agr(first2, n, label):
        return first2 + fixed("oldagr/" + label, n - 2)

    for nm, f2, n, desc in (("agr_old_v1_total_8013", b"\x00\x01", 8013, "old packet version 1, total 8,013 bytes"),
                            ("agr_old_v2_total_8015", b"\x00\x02", 8015, "old packet version 2, total 8,015 bytes"),
                            ("agr_old_v1_data_size_3386", b"\x00\x01", 3386, "version 1 at the data size 3,386 (Errata E6): the lower bound of an old packet"),
                            ("agr_old_v2_data_size_3388", b"\x00\x02", 3388, "version 2 at the data size 3,388")):
        K_.add_agreement(nm, "old_packet",
                         desc + " (synthetic: only the first two bytes and the length are classified)",
                         old_agr(f2, n, nm), "B", "A", "A", "old_packet", "old_packet", twin=None,
                         mutation={"op": "prefix_then_fixed_bytes", "prefix": hx(f2),
                                   "label": "oldagr/" + nm, "length": n})
    K_.add_agreement("agr_old_v1_below_data_size_3385", "old_packet",
                     "first bytes 00 01 but 3,385 bytes: shorter than the data size, not an old packet",
                     old_agr(b"\x00\x01", 3385, "b3385"), "B", "A", "A", "not_openable", "length",
                     twin="agr_old_v1_data_size_3386",
                     mutation={"op": "prefix_then_fixed_bytes", "prefix": "0001", "label": "oldagr/b3385",
                               "length": 3385})
    K_.add_agreement("agr_old_v2_below_data_size_3387", "old_packet",
                     "first bytes 00 02 but 3,387 bytes: below version 2's data size 3,388",
                     old_agr(b"\x00\x02", 3387, "b3387"), "B", "A", "A", "not_openable", "length",
                     twin="agr_old_v2_data_size_3388",
                     mutation={"op": "prefix_then_fixed_bytes", "prefix": "0002", "label": "oldagr/b3387",
                               "length": 3387})
    K_.add_agreement("agr_unknown_version_00_03", "old_packet",
                     "first bytes 00 03, 8,013 bytes: an unknown version is not an old packet",
                     old_agr(b"\x00\x03", 8013, "v3"), "B", "A", "A", "not_openable", "length",
                     twin="agr_old_v1_total_8013",
                     mutation={"op": "prefix_then_fixed_bytes", "prefix": "0003", "label": "oldagr/v3",
                               "length": 8013})

    return K_


# ===========================================================================
# Serialisation
# ===========================================================================

def kat_json(ids, ss_a2, cv, K_):
    meta = {
        "label": "self-consistency vectors from section 5 of the approved plan "
                 "docs/plans/approved/2026-12-23-contact-request-privacy.md (independent oracle, "
                 "not an audit); the primitives and the key schedule are checked against the "
                 "outside vector in hpke_mlkem1024_a2.json before this file is written",
        "generator": "web-wallet/test/fixtures/connect_seal_oracle.py",
        "regenerate": "python3 -I web-wallet/test/fixtures/connect_seal_oracle.py   (--check compares)",
        "encoding": "every byte string is a lowercase hex string; integers are JSON numbers; "
                    "multi-byte integers inside bytes are big-endian",
        "fixed_input_derivation": "fixed(label, n) = SHAKE-256(\"NDS-connect-seal-oracle-v1/\" || label)[0:n]",
        "kem": "ML-KEM-1024 (FIPS 203). Every seal gives its KEM randomness m (32 bytes): "
               "Encaps_internal(pk, m) gives (shared secret, enc); the body is reproducible byte for byte. "
               "identities[].seed is d || z (64 bytes, KeyGen_internal) and .sk is the 3,168-byte expanded "
               "decapsulation key.",
        "stand_in": "B_r3 is a second ML-KEM-1024 key pair of B's size, standing in for B's round-3 key "
                    "(a real round-3 public key has the same 1,568 bytes and also passes the FIPS 203 "
                    "modulus check; no pinned round-3 reference is used here). A body sealed to it must not "
                    "open with B's ML-KEM key.",
        "fingerprints": "opaque fixed 64-byte values (64 x 0x11, 0x22, 0x33, 0x44); no derivation is implied",
        "how_a_case_is_used": [
            "request_cases[i].open names the recipient (own key) and the writer (taken from the record); "
            "read_request: empty body -> withdrawn; length 7691 or 7723 and first four bytes 44 4e 41 52 -> "
            "old_format; length != 1929 -> step length; first 16 bytes != tag -> step tag; decapsulate enc "
            "with the recipient's sk; info = tag || writer_fp || recipient_fp; AES-256-GCM open with the "
            "derived key and nonce and empty associated data, failure -> step gcm; then the rules of 5.3, "
            "failure -> step plaintext (the name of the broken rule is in expect.rule: informational, the "
            "order of testing is not part of the format).",
            "agreement_cases[i].open names the reader (own key), the writer (from the record) and the "
            "contact; other_fp = the one of {reader, contact} that is not the writer; info = tag || writer_fp "
            "|| other_fp || reader_fp; the reader opens seal position 1 when reader == writer, else position "
            "2; first two bytes 00 01 (length >= 3386) or 00 02 (length >= 3388) -> old_packet; length != 3248 "
            "-> step length; tag mismatch -> step tag; GCM failure -> step gcm; an all-zero salt -> step "
            "plaintext (rule salt_zero).",
            "expect.result is the outcome class: request cases opened | bad_request | old_format | "
            "withdrawn; agreement cases opened | not_openable | old_packet.",
            "twin names the case of the same body unbroken (or the nearest valid one), which must open "
            "in the same run; build is present when the body is a fresh seal (test-only seal entry: "
            "same pk, info, plaintext, kem_randomness_m must give the same body); mutation says how a body "
            "was made from another case.",
            "strict_utf8_only marks a note that only a strict RFC 3629 decoder (no overlong forms, no "
            "surrogates, nothing above U+10FFFF) refuses; the plan does not pin the UTF-8 definition.",
        ],
        "lengths": {
            "request_body": REQ_BODY_LEN, "request_plaintext": REQ_PT_LEN,
            "agreement_body": AGR_BODY_LEN, "mlkem1024_pk": EK_LEN, "mlkem1024_sk": DK_LEN,
            "mlkem1024_enc": CT_LEN, "fingerprint": FP_LEN, "gcm_tag": 16, "nonce": NN,
            "old_request_lengths": list(OLD_REQ_LENGTHS),
        },
    }
    constants = {
        "tag_request": hx(TAG_REQ), "tag_agreement": hx(TAG_AGR), "suite_id": hx(SUITE_ID),
        "v": hx(V), "z_48_zero_bytes": hx(Z), "old_request_magic": hx(OLD_REQ_MAGIC),
        "old_agreement_prefixes": {"0001": 3386, "0002": 3388},
        "base_time": BASE_TIME,
        "request_plaintext_layout": [
            {"field": "kind", "offset": 0, "length": 1}, {"field": "time", "offset": 1, "length": 8},
            {"field": "salt", "offset": 9, "length": 32},
            {"field": "answered_salt", "offset": 41, "length": 32},
            {"field": "note_length", "offset": 73, "length": 1}, {"field": "note", "offset": 74, "length": 255}],
        "request_body_layout": [
            {"field": "tag", "offset": 0, "length": 16}, {"field": "enc", "offset": 16, "length": 1568},
            {"field": "ct", "offset": 1584, "length": 329}, {"field": "gcm_tag", "offset": 1913, "length": 16}],
        "agreement_body_layout": [
            {"field": "tag", "offset": 0, "length": 16},
            {"field": "seal1_enc", "offset": 16, "length": 1568}, {"field": "seal1_ct", "offset": 1584, "length": 32},
            {"field": "seal1_gcm_tag", "offset": 1616, "length": 16},
            {"field": "seal2_enc", "offset": 1632, "length": 1568}, {"field": "seal2_ct", "offset": 3200, "length": 32},
            {"field": "seal2_gcm_tag", "offset": 3232, "length": 16}],
    }
    identities = [{
        "name": i["name"], "fp": hx(i["fp"]), "mlkem_seed_d_z": hx(i["seed"]),
        "mlkem_pk": hx(i["pk"]), "mlkem_sk": hx(i["sk"]),
    } for i in (ids["A"], ids["B"], ids["X"], ids["C"], ids["B_r3"])]
    return {
        "meta": meta,
        "constants": constants,
        "identities": identities,
        "plan_check_values": cv,
        "request_cases": K_.req_cases,
        "agreement_cases": K_.agr_cases,
    }


def dumps(obj):
    return json.dumps(obj, indent=1, ensure_ascii=True) + "\n"


def main(argv):
    check = "--check" in argv
    draft = None
    if "--from-draft" in argv:
        draft = argv[argv.index("--from-draft") + 1]

    # Gate 1
    if draft:
        a2 = extract_a2(draft)
        a2_text = dumps(a2)
        if check:
            on_disk = open(A2_PATH, "r").read()
            need(on_disk == a2_text, "hpke_mlkem1024_a2.json differs from the draft's text")
        else:
            open(A2_PATH, "w").write(a2_text)
        print("gate 1: vector A.2 extracted from the draft text (SHA-256 %s)" % DRAFT_SHA256)
    else:
        need(os.path.exists(A2_PATH), "hpke_mlkem1024_a2.json missing; run with --from-draft PATH")
        a2 = json.load(open(A2_PATH))
        print("gate 1: vector A.2 read from hpke_mlkem1024_a2.json")
    a2_check_shape(a2)
    print("gate 1: A.2 shape and lengths ok (10 encryptions, 5 exports)")

    # Gate 2
    reproduce_a2(a2)
    print("gate 2: A.2 reproduced completely from skRm: pkRm, enc, shared_secret, key, base_nonce, "
          "exporter_secret, 10 ciphertexts, 5 exported values")
    ss_a2 = bytes.fromhex(a2["setup"]["shared_secret"])

    # Gate 3
    cv = check_values(ss_a2)
    print("gate 3: plan check values of 5.4 and 5.6 reproduced (request, acceptance, "
          "agreement writer seal, agreement other seal)")

    # Gate 4
    ids = build_identities()
    K_ = build_kat(ids, ss_a2, cv)
    out = kat_json(ids, ss_a2, cv, K_)
    text = dumps(out)
    print("gate 4: %d request cases, %d agreement cases built and each read back by the oracle's reader"
          % (len(K_.req_cases), len(K_.agr_cases)))
    for c in K_.req_cases:
        print("  req  %-45s %-13s %s%s" % (c["name"], c["group"], c["expect"]["result"] + "/" + c["expect"]["step"],
                                           ("/" + c["expect"]["rule"]) if "rule" in c["expect"] else ""))
    for c in K_.agr_cases:
        print("  agr  %-45s %-13s %s%s" % (c["name"], c["group"], c["expect"]["result"] + "/" + c["expect"]["step"],
                                           ("/" + c["expect"]["rule"]) if "rule" in c["expect"] else ""))

    if check:
        on_disk = open(KAT_PATH, "r").read() if os.path.exists(KAT_PATH) else None
        if on_disk != text:
            print("CHECK FAILED: connect_seal_kat.json differs from a fresh run")
            return 1
        print("check ok: connect_seal_kat.json%s identical to a fresh run"
              % (" and hpke_mlkem1024_a2.json" if draft else ""))
        return 0
    open(KAT_PATH, "w").write(text)
    print("wrote %s (%d bytes, SHA-256 %s)" % (KAT_PATH, len(text.encode()),
                                              hashlib.sha256(text.encode()).hexdigest()))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except OracleError as e:
        print("ORACLE STOPPED: " + str(e), file=sys.stderr)
        sys.exit(2)
