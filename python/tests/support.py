"""Synthetic keys and small builders. Every seed is the SHA-256 of a published label. Never use."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa

from ascription import (
    TYPE_AAUTH,
    PinnedAscriptions,
    Signer,
    pinned_ascriptions,
    signer_from_private_key,
)
from ascription._encoding import b64url_encode, sha256_b64url
from ascription.create import _create
from ascription.provider import _issue

NOW = 1797000100
ISSUER = "https://operator.example"
DOMAIN = "operator.example"
ORIGIN = "https://data.example"
KID = "SYNTHETIC-op-key-1"
ALGS = ("Ed25519", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def seed(label: str) -> bytes:
    return hashlib.sha256(f"SYNTHETIC python sdk {label}. Never use.".encode()).digest()


def signer(alg: str, label: str) -> Signer:
    data = seed(f"{label} {alg}")
    match alg:
        case "Ed25519":
            return signer_from_private_key(ed25519.Ed25519PrivateKey.from_private_bytes(data))
        case "ES256":
            number = int.from_bytes(data, "big")
            return signer_from_private_key(ec.derive_private_key(number, ec.SECP256R1()))
        case "ML-DSA-44":
            return signer_from_private_key(mldsa.MLDSA44PrivateKey.from_seed_bytes(data))
        case "ML-DSA-65":
            return signer_from_private_key(mldsa.MLDSA65PrivateKey.from_seed_bytes(data))
        case _:
            return signer_from_private_key(mldsa.MLDSA87PrivateKey.from_seed_bytes(data))


PROVIDER = signer("Ed25519", "provider")
AGENT = signer("Ed25519", "agent")


def pins(provider: Signer = PROVIDER) -> dict[str, list[Mapping[str, Any]]]:
    return {ISSUER: [{**provider.public_jwk, "kid": KID}]}


def ascription_pins(domain: str = DOMAIN, provider: str = DOMAIN) -> PinnedAscriptions:
    return pinned_ascriptions({domain: [{"provider": provider, "type": TYPE_AAUTH}]})


def token(provider: Signer = PROVIDER, agent: Signer = AGENT, now: int = NOW) -> str:
    return _issue(
        signer=provider,
        issuer=ISSUER,
        kid=KID,
        agent_public_jwk=agent.public_jwk,
        ascription_domain=DOMAIN,
        agent_id="aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example",
        lifetime_seconds=3600,
        now=lambda: now,
        jti="SYNTHETIC-t1",
    ).agent_token


def act(**change: Any) -> bytes:
    given: dict[str, Any] = {
        "signer": AGENT,
        "agent_token": token(),
        "aud": ORIGIN,
        "claims": {},
        "proofs": [],
        "nonce": None,
        "lifetime_seconds": 120,
        "now": lambda: NOW,
        "jti": "SYNTHETIC-1",
    }
    return _create(**{**given, **change}).bundle


def raw_jws(signer: Signer, header: bytes | dict[str, Any], payload: bytes | dict[str, Any]) -> str:
    """A signed JWS over exactly these bytes, however wrong they are."""
    parts = [
        b64url_encode(part if isinstance(part, bytes) else json.dumps(part).encode())
        for part in (header, payload)
    ]
    data = ".".join(parts)
    return f"{data}.{b64url_encode(signer.sign(data.encode()))}"


def token_payload(**change: Any) -> dict[str, Any]:
    payload = {
        "iss": ISSUER,
        "dwk": "aauth-agent.json",
        "sub": "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example",
        "cnf": {"jwk": dict(AGENT.public_jwk)},
        "ascription_domain": DOMAIN,
        "jti": "SYNTHETIC-t1",
        "iat": NOW,
        "exp": NOW + 3600,
    }
    return {**payload, **change}


def act_payload(**change: Any) -> dict[str, Any]:
    payload = {
        "iss": "aauth:Qm7tX2vR9cLp4ZsW8nKd3A@operator.example",
        "aud": ORIGIN,
        "ascription": {"domain": DOMAIN, "type": TYPE_AAUTH},
        "iat": NOW,
        "exp": NOW + 120,
        "jti": "SYNTHETIC-1",
    }
    return {**payload, **change}


TOKEN_HEADER = {"alg": "Ed25519", "typ": "aa-agent+jwt", "kid": KID}
ACT_HEADER = {"alg": "Ed25519", "typ": "ascription-act+jwt"}


def with_raw_proofs(proofs: list[str]) -> bytes:
    """A signed bundle that lists these proofs, whatever `create_act` thinks of them."""
    listed = [sha256_b64url(proof.encode()) for proof in proofs]
    text = raw_jws(AGENT, ACT_HEADER, act_payload(**{"proof_digests": listed}))
    return bundle(text, None, **{"proofs": proofs})


def bundle(act_text: str, token_text: str | None = None, **more: Any) -> bytes:
    members = {"signed_act": act_text, "agent_token": token_text or token(), **more}
    return json.dumps(members).encode()
