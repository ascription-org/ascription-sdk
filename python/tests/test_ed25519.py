"""Rules K5 and T5: small-order, non-canonical and undecodable Ed25519 points."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import k8
import pytest
import support
import vectors
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ascription import (
    AscriptionError,
    OneProcessMemoryStore,
    Recipient,
    Result,
    Verifier,
    _k8_ed25519_decodes,
    create_act,
    pinned_keys,
)
from ascription._algorithms import SMALL_ORDER_KEYS, PublicKey, Refused
from ascription._encoding import b64url_encode
from ascription._k8_ed25519_decodes import decodes
from ascription.provider import issue_agent_token, make_key_file

POINTS = json.loads((vectors.SUITE / "ed25519-small-order.json").read_bytes())
ALL = POINTS["canonical"] + POINTS["non_canonical"]
P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493


D = 37095705934669439343138083508754565189542113879843219016388785533085940283555  # RFC 8032, 5.1
Y_IS_2 = (2).to_bytes(32, "little")  # the curve has no x for it


def jwk(raw: bytes) -> dict[str, Any]:
    return {"kty": "OKP", "crv": "Ed25519", "x": b64url_encode(raw), "alg": "Ed25519"}


def check(bundle: bytes, pins: Any) -> Result:
    return Verifier(
        recipient=Recipient(origin=support.ORIGIN),
        keys=pinned_keys(pins),
        ascriptions=support.ascription_pins(),
        store=OneProcessMemoryStore(now=lambda: support.NOW),
        now=lambda: support.NOW,
    ).verify(bundle)


def test_constants_are_the_suite_s() -> None:
    assert SMALL_ORDER_KEYS == {bytes.fromhex(p["hex"]) for p in POINTS["canonical"]}
    assert len(SMALL_ORDER_KEYS) == 8 and len(POINTS["non_canonical"]) == 6


@pytest.mark.parametrize("point", ALL, ids=lambda p: p["hex"][:4] + p["hex"][-2:])
def test_refused_as_agent_key_and_as_provider_key(point: dict[str, str]) -> None:
    bad = jwk(bytes.fromhex(point["hex"]))
    good_act = support.raw_jws(support.AGENT, support.ACT_HEADER, support.act_payload())
    token = support.raw_jws(
        support.PROVIDER, support.TOKEN_HEADER, support.token_payload(cnf={"jwk": bad})
    )
    result = check(support.bundle(good_act, token), support.pins())
    assert not result.valid and result.reason == "step2.cnf-key"
    result = check(support.act(), {support.ISSUER: [{**bad, "kid": support.KID}]})
    assert not result.valid and result.reason == "step2.token-key"


def test_a_forgery_that_the_library_alone_accepts() -> None:
    """The identity key: R = B, S = 1 verifies for every message."""
    identity = (1).to_bytes(32, "little")
    base_point = (4 * pow(5, -1, P) % P).to_bytes(32, "little")
    forged = base_point + identity
    Ed25519PublicKey.from_public_bytes(identity).verify(forged, b"anything")
    with pytest.raises(Refused):
        PublicKey.from_jwk(jwk(identity))


def test_k8_d_is_the_number_rfc_8032_prints() -> None:
    assert _k8_ed25519_decodes._D == D and P == _k8_ed25519_decodes._P


def test_k8_the_denominator_is_never_zero() -> None:
    """d y^2 = -1 would need -1/d to be a square."""
    assert pow(-pow(D, -1, P) % P, (P - 1) // 2, P) == P - 1


def test_k8_the_chosen_strings() -> None:
    edge = json.loads((vectors.SUITE / "ed25519-decodes.json").read_bytes())["edge"]
    assert len(edge) == 58
    answer = {entry["hex"]: decodes(bytes.fromhex(entry["hex"])) for entry in edge}
    small = {point["hex"] for point in POINTS["canonical"]}
    for text, decoded in answer.items():
        number = int.from_bytes(bytes.fromhex(text), "little")
        y, sign = number % 2**255, number >> 255
        if text in small:
            assert decoded
        elif y >= P or y in (2, P - 2) or (y in (1, P - 1) and sign):
            assert not decoded
        else:  # the sign bit chooses between two x, so it cannot change whether there is one
            assert y == (P - 1) // 2 and decoded == decodes((number ^ 1 << 255).to_bytes(32, "little"))
        assert decoded or not k8.library_verifies(bytes.fromhex(text))
    assert not decodes(b"") and not decodes(bytes(31)) and not decodes(bytes(33))


def test_k8_keys_that_the_library_makes_pass() -> None:
    assert k8.library_keys_that_pass(200) == 200
    assert k8.library_verifies(
        Ed25519PrivateKey.from_private_bytes(k8.seed(0)).public_key().public_bytes_raw()
    )


def test_k8_a_key_that_does_not_decode_is_refused_where_it_is_read() -> None:
    bad = jwk(Y_IS_2)
    act = support.raw_jws(support.AGENT, support.ACT_HEADER, support.act_payload())
    token = support.raw_jws(
        support.PROVIDER, support.TOKEN_HEADER, support.token_payload(cnf={"jwk": bad})
    )
    result = check(support.bundle(act, token), support.pins())
    assert not result.valid and result.reason == "step2.cnf-key"
    published = {**bad, "kid": support.KID}
    result = check(support.act(), {support.ISSUER: [published]})
    assert not result.valid and result.reason == "step2.token-key"
    with pytest.raises(AscriptionError, match=r"input\.agent-key"):
        issue_agent_token(
            signer=support.PROVIDER, issuer=support.ISSUER, kid=support.KID, agent_public_jwk=bad,
            ascription_domain=support.DOMAIN,
        )
    with pytest.raises(AscriptionError, match=r"input\.keys"):
        make_key_file(issuer=support.ISSUER, jwks_uri=support.ISSUER + "/k", keys=[published])
    signer = SimpleNamespace(alg="Ed25519", public_jwk=bad, sign=support.AGENT.sign)
    with pytest.raises(AscriptionError, match=r"signer\.key"):
        create_act(signer=signer, agent_token=support.token(), aud=support.ORIGIN)


def test_k8_never_judges_the_r_of_a_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    """An `R` that does not decode passes the form check; the library then refuses the signature."""
    asked: list[bytes] = []

    def spy(raw: bytes) -> bool:
        asked.append(raw)
        return decodes(raw)

    monkeypatch.setattr("ascription._algorithms.decodes", spy)
    key = PublicKey.from_jwk(support.AGENT.public_jwk)
    with pytest.raises(Refused) as caught:
        key.verify(Y_IS_2 + support.AGENT.sign(b"m")[32:], b"m")
    assert not caught.value.form and asked == [key.raw]


def test_s_plus_l_and_non_canonical_r_are_refused() -> None:
    key = PublicKey.from_jwk(support.AGENT.public_jwk)
    signature = support.AGENT.sign(b"m")
    key.verify(signature, b"m")
    s = int.from_bytes(signature[32:], "little")
    with pytest.raises(Refused):
        key.verify(signature[:32] + (s + L).to_bytes(32, "little"), b"m")
    for point in POINTS["non_canonical"]:
        with pytest.raises(Refused) as caught:
            key.verify(bytes.fromhex(point["hex"]) + signature[32:], b"m")
        assert caught.value.form
