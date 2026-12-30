"""Signers. This package never generates, stores, exports or logs a private key."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.hashes import SHA256

from . import _names
from ._algorithms import AVAILABLE, ROWS, PublicKey, Refused
from ._encoding import Json, Malformed, b64url_encode, check_json
from .errors import AscriptionError

type PrivateKey = (
    ed25519.Ed25519PrivateKey
    | ec.EllipticCurvePrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)


class Signer(Protocol):
    """Anything that signs: a key in memory, a KMS or an HSM."""

    @property
    def alg(self) -> str: ...

    @property
    def public_jwk(self) -> Mapping[str, Json]: ...

    def sign(self, data: bytes, /) -> bytes:
        """The JWS signature of `data` (for ES256, the 64 bytes r and s, not DER)."""


class _KeySigner:
    def __init__(self, key: PrivateKey) -> None:
        self._key = key
        self.public_jwk: Mapping[str, Json]
        if isinstance(key, ed25519.Ed25519PrivateKey):
            self.alg = "Ed25519"
            x = b64url_encode(key.public_key().public_bytes_raw())
            self.public_jwk = {"kty": "OKP", "crv": "Ed25519", "x": x, "alg": self.alg}
        elif isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            self.alg = "ES256"
            point = key.public_key().public_numbers()
            self.public_jwk = {
                "kty": "EC",
                "crv": "P-256",
                "x": b64url_encode(point.x.to_bytes(32, "big")),
                "y": b64url_encode(point.y.to_bytes(32, "big")),
                "alg": self.alg,
            }
        else:
            for kind, alg in (
                (mldsa.MLDSA44PrivateKey, "ML-DSA-44"),
                (mldsa.MLDSA65PrivateKey, "ML-DSA-65"),
                (mldsa.MLDSA87PrivateKey, "ML-DSA-87"),
            ):
                if isinstance(key, kind):
                    self.alg = alg
                    pub = b64url_encode(key.public_key().public_bytes_raw())
                    self.public_jwk = {"kty": "AKP", "alg": alg, "pub": pub}
                    break
            else:
                if hasattr(key, "public_key"):
                    raise AscriptionError("signer.alg", "a key of an algorithm not in Appendix B")
                raise AscriptionError("signer.key", "not a private key object of `cryptography`")

    def sign(self, data: bytes, /) -> bytes:
        if isinstance(self._key, ec.EllipticCurvePrivateKey):
            r, s = decode_dss_signature(self._key.sign(data, ec.ECDSA(SHA256())))
            return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        return self._key.sign(data)


def signer_from_private_key(key: PrivateKey) -> Signer:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    A signer over a private key object of the `cryptography` package."""
    return _KeySigner(key)


def checked_public_key(jwk: object, code: str) -> PublicKey:
    """The key in a JWK that is about to be used or vouched for."""
    if not isinstance(jwk, Mapping):
        raise AscriptionError(code, "not a JWK")
    if not _names.PRIVATE_JWK_MEMBERS.isdisjoint(jwk):
        raise AscriptionError(code, "the public JWK has a private member")
    try:
        check_json(jwk)
        return PublicKey.from_jwk(jwk)
    except (Malformed, Refused):
        raise AscriptionError(code, "the key fails the checks of Appendix B") from None


def signer_key(signer: Signer) -> PublicKey:
    if not all(hasattr(signer, name) for name in ("alg", "public_jwk", "sign")):
        raise AscriptionError("input.options", "a signer has alg, public_jwk and sign")
    alg = signer.alg
    if not isinstance(alg, str) or alg not in ROWS:
        raise AscriptionError("signer.alg", "the signer's alg is not a row of Appendix B")
    if alg not in AVAILABLE:
        raise AscriptionError(
            "signer.alg-unavailable", "the installed cryptography library lacks this algorithm"
        )
    key = checked_public_key(signer.public_jwk, "signer.key")
    if alg != key.alg:
        raise AscriptionError("signer.key", "the signer's public JWK has another alg")
    return key


def sign_compact(signer: Signer, key: PublicKey, header: bytes, payload: bytes) -> tuple[str, str]:
    """The signing input and the compact JWS. The signature is checked before it leaves."""
    signing_input = f"{b64url_encode(header)}.{b64url_encode(payload)}"
    data = signing_input.encode("ascii")
    try:
        signature = signer.sign(data)
    except Exception as error:
        raise AscriptionError("signer.failed", "the signer raised; see the cause") from error
    if not isinstance(signature, bytes):
        raise AscriptionError("signer.signature", "the signer did not return bytes")
    try:
        key.verify(signature, data)
    except Refused:
        raise AscriptionError(
            "signer.signature", "the signature does not verify under the signer's public JWK"
        ) from None
    return signing_input, f"{signing_input}.{b64url_encode(signature)}"
