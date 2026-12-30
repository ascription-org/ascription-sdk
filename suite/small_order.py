#!/usr/bin/env python3
"""The eight points of small order on edwards25519, and their non-canonical encodings.

Computed here from the curve's definition (RFC 8032 section 5.1) with integer arithmetic only: no cryptography
library, no SDK code, no constant copied from elsewhere. This is a test tool. It must never be used to sign or verify.

Method: a curve point P has order dividing 8L, so [L]P has order dividing 8. Points are taken from y = 2, 3, ...
until one gives a point of order exactly 8; its eight multiples are the whole small-order subgroup.

  python3 suite/small_order.py            print the JSON
  python3 suite/small_order.py --check    compare with suite/ed25519-small-order.json, byte for byte
"""
import base64, json, pathlib, sys

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
IDENTITY = (0, 1)


def on_curve(pt):
    x, y = pt
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


def add(a, b):
    (x1, y1), (x2, y2) = a, b
    t = D * x1 * x2 * y1 * y2 % P
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P, (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P)


def mul(k, pt):
    out = IDENTITY
    while k:
        if k & 1:
            out = add(out, pt)
        pt = add(pt, pt)
        k >>= 1
    return out


def x_for(y):
    """A square root of (y^2 - 1) / (d y^2 + 1), or None (RFC 8032 section 5.1.3)."""
    x2 = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P:
        x = x * pow(2, (P - 1) // 4, P) % P
    return None if (x * x - x2) % P else x


def order(pt):
    n, q = 1, pt
    while q != IDENTITY:
        q, n = add(q, pt), n + 1
    return n


def encoding(y, sign):
    return (y | (sign << 255)).to_bytes(32, "little")


def entry(raw, **more):
    return {"hex": raw.hex(), "x": base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), **more}


def compute():
    y = 2
    while True:
        x = x_for(y)
        if x is not None:
            t = mul(L, (x, y))
            if order(t) == 8:
                break
        y += 1
    points = [mul(k, t) for k in range(8)]
    assert len(set(points)) == 8 and all(on_curve(q) and mul(8, q) == IDENTITY for q in points)
    canonical, other = [], []
    for (px, py) in points:
        raw = encoding(py, px & 1)
        canonical.append(entry(raw, order=order((px, py))))
        if px == 0:  # RFC 8032 5.1.3: x = 0 with the sign bit set does not decode
            other.append(entry(encoding(py, 1), of=raw.hex(), why="x = 0 with the sign bit set"))
        if py + P < 2**255:  # y written as y + p: not below p
            other.append(entry(encoding(py + P, px & 1), of=raw.hex(), why="y written as y + p"))
            if px == 0:
                other.append(entry(encoding(py + P, 1), of=raw.hex(), why="y written as y + p, x = 0 with the sign bit set"))
    return {
        "note": "SYNTHETIC test data, computed by suite/small_order.py from the curve's definition. `x` is the value "
                "a JWK would carry. A verifier refuses every one of these as a key (Appendix B, Ed25519 row).",
        "canonical": sorted(canonical, key=lambda e: e["hex"]),
        "non_canonical": sorted(other, key=lambda e: e["hex"]),
    }


if __name__ == "__main__":
    text = json.dumps(compute(), indent=2) + "\n"
    target = pathlib.Path(__file__).with_name("ed25519-small-order.json")
    if "--check" in sys.argv[1:]:
        same = target.read_text(encoding="utf-8") == text
        print("small-order file:", "reproduced byte for byte" if same else "DIFFERS")
        sys.exit(0 if same else 1)
    sys.stdout.write(text)
