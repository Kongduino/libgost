#!/usr/bin/env python3
"""
Independent reference for GOST R 34.10-2012 and VKO_GOSTR3410_2012_256/512.

Plain affine arithmetic on Python integers, written for clarity, not speed or
side-channel resistance. It is used to:

  1. check itself against every official test vector available:
       - GOST R 34.10-2012 / RFC 7091 section 7 (signature, 256-bit test curve)
       - R 50.1.113-2016 A.9 / A.10 (VKO 256 and 512, 512-bit paramSetA curve)
  2. generate, only if all of those pass:
       - gost3410_curves.h       curve constants in the form gost3410.c uses
       - test_vectors_gost3410.h vectors on id-tc26-gost-3410-12-256-paramSetB,
                                 for which no official vectors are published

Streebog comes from this repository's C implementation (already checked
against the standard's vectors), loaded as a shared library:

  cc -shared -fPIC -O2 -o libstreebog.dylib streebog.c kuznyechik.c
  python3 tools/gost3410_ref.py --lib ./libstreebog.dylib --out .

Conventions (as in gost-engine / RFC 4491 / RFC 7836):
  private key, public key coordinates, UKM, VKO input: little-endian
  digest -> integer alpha: little-endian
  signature: s || r, each big-endian, 2 x 32 bytes
"""
import argparse
import ctypes
import os
import sys

# --------------------------------------------------------------- curves --

CURVES = {
    # GOST R 34.10-2012 test curve (RFC 7091 7.1), 1.2.643.2.2.35.0
    "test": dict(
        p=0x8000000000000000000000000000000000000000000000000000000000000431,
        a=0x7,
        b=0x5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E,
        q=0x8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3,
        x=0x2,
        y=0x08E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8),
    # id-tc26-gost-3410-12-256-paramSetB = id-GostR3410-2001-CryptoPro-A-ParamSet
    "paramSetB": dict(
        p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97,
        a=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94,
        b=0xA6,
        q=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893,
        x=0x1,
        y=0x8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14),
    # id-tc26-gost-3410-12-512-paramSetA (only used to check VKO vectors)
    "512A": dict(
        p=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
              "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7", 16),
        a=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
              "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC4", 16),
        b=int("E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265"
              "EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760", 16),
        q=int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
              "27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275", 16),
        x=0x3,
        y=int("7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921DF16"
              "26BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4", 16)),
}


class Curve:
    def __init__(self, name, p, a, b, q, x, y):
        self.name, self.p, self.a, self.b, self.q = name, p, a, b, q
        self.G = (x, y)
        self.size = (p.bit_length() + 7) // 8

    def on_curve(self, P):
        if P is None:
            return True
        x, y = P
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def add(self, P, Q):
        p = self.p
        if P is None:
            return Q
        if Q is None:
            return P
        if P[0] == Q[0]:
            if (P[1] + Q[1]) % p == 0:
                return None
            lam = (3 * P[0] * P[0] + self.a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return (x, (lam * (P[0] - x) - P[1]) % p)

    def mul(self, k, P):
        R = None
        while k:
            if k & 1:
                R = self.add(R, P)
            P = self.add(P, P)
            k >>= 1
        return R


def le2int(b):
    return int.from_bytes(b, "little")


def int2le(v, n):
    return v.to_bytes(n, "little")


# ------------------------------------------------------------- Streebog --

class Streebog:
    def __init__(self, path):
        self.lib = ctypes.CDLL(path)

    def h256(self, data):
        out = ctypes.create_string_buffer(32)
        self.lib.streebog256(data, ctypes.c_size_t(len(data)), out)
        return out.raw

    def h512(self, data):
        out = ctypes.create_string_buffer(64)
        self.lib.streebog512(data, ctypes.c_size_t(len(data)), out)
        return out.raw


# ------------------------------------------------- 34.10 sign / verify --

def digest_to_e(c, digest):
    e = le2int(digest) % c.q
    return e if e else 1


def sign_e(c, d, e, k):
    """GOST R 34.10-2012 6.1 with explicit e and k. Returns (r, s)."""
    C = c.mul(k, c.G)
    r = C[0] % c.q
    s = (r * d + k * e) % c.q
    assert r and s
    return r, s


def verify_e(c, Q, e, r, s):
    q = c.q
    if not (0 < r < q and 0 < s < q):
        return False
    v = pow(e, -1, q)
    z1, z2 = s * v % q, -r * v % q
    C = c.add(c.mul(z1, c.G), c.mul(z2, Q))
    return C is not None and C[0] % q == r


def pack_sig(c, r, s):
    n = c.size
    return s.to_bytes(n, "big") + r.to_bytes(n, "big")


# ------------------------------------------------------------------ VKO --

def vko(c, sb, d, Q, ukm, bits):
    """VKO_GOSTR3410_2012_{256,512} (RFC 7836 4.3), cofactor 1."""
    K = c.mul(le2int(ukm) * d % c.q, Q)
    data = int2le(K[0], c.size) + int2le(K[1], c.size)
    return sb.h256(data) if bits == 256 else sb.h512(data)


# ------------------------------------------------------- official KATs --

def h(s):
    return bytes.fromhex(s)


def check(name, cond):
    print(("PASS  " if cond else "FAIL  ") + name)
    if not cond:
        sys.exit("reference self-check failed; nothing generated")


def official_kats(curves, sb):
    c = curves["test"]
    check("test curve: G on curve, q*G = O", c.on_curve(c.G) and c.mul(c.q, c.G) is None)
    d = 0x7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28
    Q = c.mul(d, c.G)
    check("RFC 7091 7.1 Q = d*P", Q == (
        0x7F2B49E270DB6D90D8595BEC458B50C58585BA1D4E9B788F6689DBD8E56FD80B,
        0x26F1B489D6701DD185C8413A977B3CBBAF64D1C593D26627DFFB101A87FF77DA))
    e = 0x2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5
    k = 0x77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3
    C = c.mul(k, c.G)
    check("RFC 7091 7.2 C = k*P", C == (
        0x41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493,
        0x489C375A9941A3049E33B34361DD204172AD98C3E5916DE27695D22A61FAE46E))
    r, s = sign_e(c, d, e, k)
    check("RFC 7091 7.2 r, s", (r, s) == (
        0x41AA28D2F1AB148280CD9ED56FEDA41974053554A42767B83AD043FD39DC0493,
        0x01456C64BA4642A1653C235A98A60249BCD6D3F746B631DF928014F6C5BF9C40))
    v = pow(e, -1, c.q)
    check("RFC 7091 7.3 v, z1, z2", (v, s * v % c.q, -r * v % c.q) == (
        0x271A4EE429F84EBC423E388964555BB29D3BA53C7BF945E5FAC8F381706354C2,
        0x5358F8FFB38F7C09ABC782A2DF2A3927DA4077D07205F763682F3A76C9019B4F,
        0x03221B4FBBF6D101074EC14AFAC2D4F7EFAC4CF9FEC1ED11BAE336D27D527665))
    check("RFC 7091 7.3 verify", verify_e(c, Q, e, r, s))

    c = curves["512A"]
    check("512 paramSetA: G on curve, q*G = O", c.on_curve(c.G) and c.mul(c.q, c.G) is None)
    a_priv = le2int(h(
        "c990ecd972fce84ec4db022778f50fcac726f46708384b8d458304962d7147f8"
        "c2db41cef22c90b102f2968404f9b9be6d47c79692d81826b32b8daca43cb667"))
    a_pub = h(
        "aab0eda4abff21208d18799fb9a8556654ba783070eba10cb9abb253ec56dcf5"
        "d3ccba6192e464e6e5bcb6dea137792f2431f6c897eb1b3c0cc14327b1adc0a7"
        "914613a3074e363aedb204d38d3563971bd8758e878c9db11403721b48002d38"
        "461f92472d40ea92f9958c0ffa4c93756401b97f89fdbe0b5e46e4a4631cdb5a")
    b_priv = le2int(h(
        "48c859f7b6f11585887cc05ec6ef1390cfea739b1a18c0d4662293ef63b79e3b"
        "8014070b44918590b4b996acfea4edfbbbcccc8c06edd8bf5bda92a51392d0db"))
    b_pub = h(
        "192fe183b9713a077253c72c8735de2ea42a3dbc66ea317838b65fa32523cd5e"
        "fca974eda7c863f4954d1147f1f2b25c395fce1c129175e876d132e94ed5a651"
        "04883b414c9b592ec4dc84826f07d0b6d9006dda176ce48c391e3f97d102e03b"
        "b598bf132a228a45f7201aba08fc524a2d77e43a362ab022ad4028f75bde3b79")
    A = (le2int(a_pub[:64]), le2int(a_pub[64:]))
    B = (le2int(b_pub[:64]), le2int(b_pub[64:]))
    check("R 50.1.113 A.9 public keys = d*P", c.mul(a_priv, c.G) == A and c.mul(b_priv, c.G) == B)
    ukm = h("1d80603c8544c727")
    kek256 = h("c9a9a77320e2cc559ed72dce6f47e2192ccea95fa648670582c054c0ef36c221")
    kek512 = h("79f002a96940ce7bde3259a52e015297adaad84597a0d205b50e3e1719f97bfa"
               "7ee1d2661fa9979a5aa235b558a7e6d9f88f982dd63fc35a8ec0dd5e242d3bdf")
    check("R 50.1.113 A.9 VKO_GOSTR3410_2012_256 (both sides)",
          vko(c, sb, a_priv, B, ukm, 256) == kek256 == vko(c, sb, b_priv, A, ukm, 256))
    check("R 50.1.113 A.10 VKO_GOSTR3410_2012_512 (both sides)",
          vko(c, sb, a_priv, B, ukm, 512) == kek512 == vko(c, sb, b_priv, A, ukm, 512))


# ----------------------------------------------------------- generation --

LIMBS = 8
R = 1 << 256


def limbs(v):
    return [(v >> (32 * i)) & 0xFFFFFFFF for i in range(LIMBS)]


def c_limbs(v):
    return "{" + ", ".join("0x%08xu" % x for x in limbs(v)) + "}"


def curve_struct(c, cname, oid_comment):
    p, q = c.p, c.q
    m = lambda v: v * R % p  # to Montgomery form mod p
    fields = [
        ("p", c_limbs(p)), ("p_rr", c_limbs(R * R % p)),
        ("q", c_limbs(q)), ("q_rr", c_limbs(R * R % q)),
        ("a", c_limbs(m(c.a))), ("b", c_limbs(m(c.b))), ("b3", c_limbs(m(3 * c.b % p))),
        ("gx", c_limbs(m(c.G[0]))), ("gy", c_limbs(m(c.G[1]))),
        ("one", c_limbs(m(1))),
    ]
    out = "/* %s */\nconst gost3410_curve %s = {\n" % (oid_comment, cname)
    out += '  "%s",\n' % c.name
    out += "  0x%08xu, /* p_inv = -p^-1 mod 2^32 */\n" % ((-pow(p, -1, 1 << 32)) % (1 << 32))
    out += "  0x%08xu, /* q_inv = -q^-1 mod 2^32 */\n" % ((-pow(q, -1, 1 << 32)) % (1 << 32))
    for name, val in fields:
        out += "  %s, /* %s */\n" % (val, name)
    return out + "};\n\n"


def gen_curves(curves):
    out = ("/* Generated by tools/gost3410_ref.py -- do not edit.\n"
           " * Curve constants for gost3410.c: 8 x 32-bit little-endian limbs;\n"
           " * a, b, b3 = 3b, gx, gy, one are in Montgomery form (x * 2^256 mod p). */\n"
           "#include \"gost3410.h\"\n\n")
    out += curve_struct(curves["paramSetB"], "gost3410_paramSetB",
                        "id-tc26-gost-3410-12-256-paramSetB (= id-GostR3410-2001-CryptoPro-A-ParamSet)")
    out += curve_struct(curves["test"], "gost3410_test_curve",
                        "GOST R 34.10-2012 test curve (RFC 7091 7.1), for known-answer tests only")
    return out


def carr(name, b):
    s = "static const uint8_t %s[%d] = {" % (name, len(b))
    for i in range(0, len(b), 16):
        s += "\n  " + ", ".join("0x%02x" % x for x in b[i:i + 16]) + ","
    return s + "\n};\n"


def gen_vectors(curves, sb):
    c = curves["paramSetB"]
    out = ("/* Generated by tools/gost3410_ref.py -- do not edit.\n"
           " * GOST R 34.10-2012 / VKO vectors on id-tc26-gost-3410-12-256-paramSetB,\n"
           " * produced by the Python reference after it passed the official vectors\n"
           " * (RFC 7091 section 7, R 50.1.113-2016 A.9/A.10). No official vectors\n"
           " * exist for this curve. Encodings: keys and UKM little-endian,\n"
           " * signature s || r big-endian. */\n"
           "#ifndef TEST_VECTORS_GOST3410_H\n#define TEST_VECTORS_GOST3410_H\n\n#include <stdint.h>\n\n")

    def det_scalar(label):
        v = le2int(sb.h512(label)) % c.q
        assert v
        return v

    keys = {}
    for who in ("A", "B"):
        d = det_scalar(b"gost3410 test key " + who.encode())
        Q = c.mul(d, c.G)
        assert c.on_curve(Q)
        keys[who] = (d, Q)
        out += carr("pb_priv_" + who, int2le(d, 32))
        out += carr("pb_pub_" + who, int2le(Q[0], 32) + int2le(Q[1], 32))

    # Signatures with fixed k
    msgs = [b"", b"Meshtastic GOST demo", bytes(range(200))]
    out += "\n#define PB_NSIG %d\n" % len(msgs)
    for i, msg in enumerate(msgs):
        dg = sb.h256(msg)
        e = digest_to_e(c, dg)
        k = det_scalar(b"gost3410 test k %d" % i)
        r, s = sign_e(c, keys["A"][0], e, k)
        assert verify_e(c, keys["A"][1], e, r, s)
        out += carr("pb_msg%d" % i, msg) if msg else "static const uint8_t pb_msg%d[1] = {0};\n" % i
        out += carr("pb_k%d" % i, int2le(k, 32))
        out += carr("pb_sig%d" % i, pack_sig(c, r, s))
    out += "static const uint8_t *const pb_msgs[] = {pb_msg0, pb_msg1, pb_msg2};\n"
    out += "static const unsigned pb_msg_lens[] = {%s};\n" % ", ".join(str(len(m)) for m in msgs)
    out += "static const uint8_t *const pb_ks[] = {pb_k0, pb_k1, pb_k2};\n"
    out += "static const uint8_t *const pb_sigs[] = {pb_sig0, pb_sig1, pb_sig2};\n\n"

    # VKO
    for name, ukm in (("8", bytes.fromhex("1d80603c8544c727")), ("1", b"\x01")):
        kek = vko(c, sb, keys["A"][0], keys["B"][1], ukm, 256)
        assert kek == vko(c, sb, keys["B"][0], keys["A"][1], ukm, 256)
        out += carr("pb_ukm" + name, ukm)
        out += carr("pb_vko256_ukm" + name, kek)

    # Test-curve signature (RFC 7091) in the library's byte encodings
    t = curves["test"]
    d = 0x7A929ADE789BB9BE10ED359DD39A72C11B60961F49397EEE1D19CE9891EC3B28
    Q = t.mul(d, t.G)
    e = 0x2DFBC1B372D89A1188C09C52E0EEC61FCE52032AB1022E8E67ECE6672B043EE5
    k = 0x77105C9B20BCD3122823C8CF6FCC7B956DE33814E95B7FE64FED924594DCEAB3
    r, s = sign_e(t, d, e, k)
    out += "\n/* RFC 7091 section 7 values, in the library's encodings */\n"
    out += carr("rfc7091_priv", int2le(d, 32))
    out += carr("rfc7091_pub", int2le(Q[0], 32) + int2le(Q[1], 32))
    out += carr("rfc7091_digest", int2le(e, 32))  # e < q, so digest -> e is the identity
    out += carr("rfc7091_k", int2le(k, 32))
    out += carr("rfc7091_sig", pack_sig(t, r, s))
    return out + "\n#endif /* TEST_VECTORS_GOST3410_H */\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lib", required=True, help="shared library built from streebog.c")
    ap.add_argument("--out", default=".", help="directory for generated headers")
    args = ap.parse_args()
    sb = Streebog(os.path.abspath(args.lib))
    curves = {k: Curve(k, **v) for k, v in CURVES.items()}
    official_kats(curves, sb)
    c = curves["paramSetB"]
    check("paramSetB: G on curve, q*G = O", c.on_curve(c.G) and c.mul(c.q, c.G) is None)
    with open(os.path.join(args.out, "gost3410_curves.c"), "w") as f:
        f.write(gen_curves(curves))
    with open(os.path.join(args.out, "test_vectors_gost3410.h"), "w") as f:
        f.write(gen_vectors(curves, sb))
    print("generated gost3410_curves.c and test_vectors_gost3410.h")


if __name__ == "__main__":
    main()
