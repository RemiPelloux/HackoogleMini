#!/usr/bin/env python3
"""Derive a NIST P-384 (secp384r1) PKCS#8 private key from a small integer scalar.

Used to reconstruct the compromised eMudhra intermediate keys (Oct 2026 incident:
eight intermediates were generated with scalars < 256, values 4, 56, 66, 115,
155, 156, 230, 237). EM DV TLS CA - G3B is scalar 156.

Usage: python3 p384_scalar_key.py <scalar> [out.pem]
Only the Python standard library is required.
"""
import base64
import sys

P = 2**384 - 2**128 - 2**96 + 2**32 - 1
A = P - 3
B = 0xB3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF
GX = 0xAA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7
GY = 0x3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973


def inv(x):
    return pow(x, P - 2, P)


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p == q:
        lam = (3 * x1 * x1 + A) * inv(2 * y1) % P
    else:
        lam = (y2 - y1) * inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    return x3, (lam * (x1 - x3) - y1) % P


def mul(k):
    r, a = None, (GX, GY)
    while k:
        if k & 1:
            r = add(r, a)
        a = add(a, a)
        k >>= 1
    return r


def dl(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x100:
        return bytes([0x81, n])
    return bytes([0x82, n >> 8, n & 0xFF])


def tlv(tag, content):
    return bytes([tag]) + dl(len(content)) + content


def b128(n):
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append(0x80 | (n & 0x7F))
        n >>= 7
    return bytes(reversed(out))


def oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    body = bytes([parts[0] * 40 + parts[1]]) + b"".join(b128(x) for x in parts[2:])
    return tlv(0x06, body)


def make_pem(priv):
    if not 1 <= priv < N:
        raise ValueError("scalar out of range")
    x, y = mul(priv)
    pub = b"\x04" + x.to_bytes(48, "big") + y.to_bytes(48, "big")
    sec1 = tlv(0x30, tlv(0x02, b"\x01") + tlv(0x04, priv.to_bytes(48, "big"))
               + tlv(0xA1, tlv(0x03, b"\x00" + pub)))
    p8 = tlv(0x30, tlv(0x02, b"\x00")
             + tlv(0x30, oid("1.2.840.10045.2.1") + oid("1.3.132.0.34"))
             + tlv(0x04, sec1))
    b64 = base64.b64encode(p8).decode()
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return "-----BEGIN PRIVATE KEY-----\n" + lines + "\n-----END PRIVATE KEY-----\n"


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        print(__doc__.strip(), file=sys.stderr)
        sys.exit(2)
    pem = make_pem(int(sys.argv[1], 0))
    if len(sys.argv) == 3:
        with open(sys.argv[2], "w") as f:
            f.write(pem)
    else:
        sys.stdout.write(pem)
