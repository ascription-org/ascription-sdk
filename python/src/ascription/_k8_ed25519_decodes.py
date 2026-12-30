"""Rule K8: does an Ed25519 public key decode (RFC 8032, section 5.1.3)? Yes or no, and nothing else.

The one exception to rule G3. The pinned library has no call that answers this
before it verifies a signature. Its limits:

- public keys only: never a signature's `R`, never a secret;
- no point is computed, added or multiplied, and `x` is not found, only whether it exists;
- it can only refuse. A key that passes is still judged by the library, which does all verifying.
"""

from __future__ import annotations

_P = 2**255 - 19
_D = -121665 * pow(121666, -1, _P) % _P


def decodes(key: bytes) -> bool:
    """Whether these 32 public bytes are the encoding of a point of the curve."""
    number = int.from_bytes(key, "little")
    y, sign = number & (2**255 - 1), number >> 255
    if len(key) != 32 or y >= _P:
        return False
    # x^2 = u / v, and v is never 0 modulo p. u / v = u * v / v^2, so it is a square exactly when u * v is.
    u, v = y * y - 1, _D * y * y + 1
    product = u * v % _P
    if product == 0:  # x is 0, which has no negative
        return sign == 0
    return pow(product, (_P - 1) // 2, _P) == 1  # Euler's criterion
