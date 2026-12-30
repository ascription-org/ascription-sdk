"""Appendix B: the accepted algorithms, their key forms and the named checks.

No curve or field arithmetic happens here. The Ed25519 checks are comparisons on public bytes, run
before the library verifies, because the library accepts keys that Appendix B refuses. Whether a key
decodes is rule K8's one test, in `_k8_ed25519_decodes`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

from . import _silent
from ._encoding import Json, Malformed, b64url_decode
from ._k8_ed25519_decodes import decodes

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_SIGN = 1 << 255

# The canonical encodings of the eight points of small order. tests/test_ed25519.py computes them.
SMALL_ORDER_KEYS = frozenset(
    bytes.fromhex(text)
    for text in (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )
)


class Refused(Exception):
    """A key or signature that fails its row's checks. `form` tells shape from equation."""

    def __init__(self, form: bool = True) -> None:
        super().__init__("form" if form else "equation")
        self.form = form


class RefusedAlg(Refused):
    """The key has no `alg`, or one that is not an accepted row."""


def _canonical_point(encoded: bytes) -> bool:
    """RFC 8032 5.1.3, as far as bytes alone show it: y < p, and no x = 0 with the sign bit set.

    A key is then tested by rule K8. An `R` that has no square root is left to the library (rule V9).
    """
    number = int.from_bytes(encoded, "little")
    y, sign = number & (_SIGN - 1), number >> 255
    return y < _P and not (sign and y in (1, _P - 1))


def _ed25519_key(raw: bytes) -> None:
    if len(raw) != 32 or not _canonical_point(raw) or raw in SMALL_ORDER_KEYS:
        raise Refused
    if not decodes(raw):
        raise Refused


def check_signature_form(alg: str, signature: bytes) -> None:
    """What a signature's bytes show without any key and without decoding a point (rule V9)."""
    if len(signature) != ROWS[alg].signature_size:
        raise Refused
    if alg == "Ed25519" and (
        not _canonical_point(signature[:32])
        or int.from_bytes(signature[32:], "little") >= _L
        or (_silent.REFUSE_SMALL_ORDER_R and signature[:32] in SMALL_ORDER_KEYS)
    ):
        raise Refused


def _ed25519_verify(raw: bytes, signature: bytes, message: bytes) -> None:
    ed25519.Ed25519PublicKey.from_public_bytes(raw).verify(signature, message)


def _p256(raw: bytes) -> ec.EllipticCurvePublicKey:
    x, y = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


def _p256_key(raw: bytes) -> None:
    if len(raw) != 64:
        raise Refused
    _p256(raw)


def _p256_verify(raw: bytes, signature: bytes, message: bytes) -> None:
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    _p256(raw).verify(encode_dss_signature(r, s), message, ec.ECDSA(SHA256()))


type _MlDsa = type[mldsa.MLDSA44PublicKey] | type[mldsa.MLDSA65PublicKey] | type[mldsa.MLDSA87PublicKey]


def _ml_dsa(kind: _MlDsa, key_size: int) -> tuple[_KeyCheck, _Verify]:
    def check(raw: bytes) -> None:
        if len(raw) != key_size:
            raise Refused
        kind.from_public_bytes(raw)

    def verify(raw: bytes, signature: bytes, message: bytes) -> None:
        kind.from_public_bytes(raw).verify(signature, message)  # pure ML-DSA, empty context

    return check, verify


type _KeyCheck = Callable[[bytes], None]
type _Verify = Callable[[bytes, bytes, bytes], None]


@dataclass(frozen=True)
class Row:
    kty: str
    crv: str | None
    members: tuple[str, ...]  # the public members, joined in this order
    member_size: int | None
    key_size: int
    signature_size: int
    check: _KeyCheck
    verify_raw: _Verify


ROWS: Mapping[str, Row] = {
    "Ed25519": Row("OKP", "Ed25519", ("x",), 32, 32, 64, _ed25519_key, _ed25519_verify),
    "ES256": Row("EC", "P-256", ("x", "y"), 32, 64, 64, _p256_key, _p256_verify),
    "ML-DSA-44": Row("AKP", None, ("pub",), None, 1312, 2420, *_ml_dsa(mldsa.MLDSA44PublicKey, 1312)),
    "ML-DSA-65": Row("AKP", None, ("pub",), None, 1952, 3309, *_ml_dsa(mldsa.MLDSA65PublicKey, 1952)),
    "ML-DSA-87": Row("AKP", None, ("pub",), None, 2592, 4627, *_ml_dsa(mldsa.MLDSA87PublicKey, 2592)),
}


def _available(alg: str) -> bool:
    """ML-DSA is experimental: a cryptography library built on an old OpenSSL lacks it (rule K6)."""
    if not alg.startswith("ML-DSA-"):
        return True
    try:
        ROWS[alg].check(bytes(ROWS[alg].key_size))
    except Exception:  # UnsupportedAlgorithm, or whatever else the library says of a key of zeros
        return False
    return True


AVAILABLE = frozenset(alg for alg in ROWS if _available(alg))


def public_bytes(row: Row, jwk: Mapping[str, Json]) -> bytes:
    """The bytes of the members this row reads. Refused if the key cannot be decoded (N11): a member is
    absent, not a string, not base64url or of the wrong length. No library is asked."""
    raw = b""
    for name in row.members:
        text = jwk.get(name)
        if not isinstance(text, str):
            raise Refused
        try:
            part = b64url_decode(text)
        except Malformed:
            raise Refused from None
        if row.member_size is not None and len(part) != row.member_size:
            raise Refused
        raw += part
    if len(raw) != row.key_size:
        raise Refused
    return raw


@dataclass(frozen=True)
class PublicKey:
    """A public key that has passed its row's checks."""

    alg: str
    raw: bytes

    @classmethod
    def from_jwk(cls, jwk: Mapping[str, Json], *, to_verify: bool = True) -> PublicKey:
        """`to_verify=False` reads a key only to publish it: an ML-DSA key then needs no ML-DSA
        code, just its size (rule O5)."""
        alg = jwk.get("alg")
        row = ROWS.get(alg) if isinstance(alg, str) else None
        if row is None or not isinstance(alg, str) or (to_verify and alg not in AVAILABLE):
            raise RefusedAlg
        if jwk.get("kty") != row.kty or (row.crv is not None and jwk.get("crv") != row.crv):
            raise Refused
        raw = public_bytes(row, jwk)
        try:
            if alg in AVAILABLE:
                row.check(raw)
        except ValueError:
            raise Refused from None
        return cls(alg, raw)

    def verify(self, signature: bytes, message: bytes) -> None:
        check_signature_form(self.alg, signature)
        try:
            ROWS[self.alg].verify_raw(self.raw, signature, message)
        except (InvalidSignature, ValueError):
            raise Refused(form=False) from None


def own_members(alg: str) -> tuple[str, ...]:
    """The members a public JWK of this `alg` has, `alg` included, in the order of rule O4."""
    row = ROWS[alg]
    if row.crv is None:
        return ("kty", "alg", *row.members)
    return ("kty", "crv", *row.members, "alg")
