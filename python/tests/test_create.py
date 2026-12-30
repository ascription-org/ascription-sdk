"""Creating acts and tokens, and what is refused before signing."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest
import support
from cryptography.hazmat.primitives.asymmetric import ec
from support import AGENT, ALGS, ISSUER, KID, NOW, PROVIDER, ORIGIN

from ascription import (
    TYPE_AAUTH,
    AscriptionError,
    OneProcessMemoryStore,
    Policy,
    Recipient,
    Valid,
    Verifier,
    attach_proofs,
    create_act,
    pinned_keys,
    signer_from_private_key,
)
from ascription import _names
from ascription._algorithms import own_members
from ascription._encoding import b64url_decode
from ascription.domain import make_ascription_file
from ascription.provider import issue_agent_token, make_key_file


@pytest.mark.parametrize("agent_alg", ALGS)
@pytest.mark.parametrize("provider_alg", ALGS)
def test_round_trip_with_the_real_clock(provider_alg: str, agent_alg: str) -> None:
    provider, agent = support.signer(provider_alg, "provider"), support.signer(agent_alg, "agent")
    issued = issue_agent_token(
        signer=provider, issuer=ISSUER, kid=KID, agent_public_jwk=agent.public_jwk, ascription_domain=support.DOMAIN
    )
    created = create_act(
        signer=agent, agent_token=issued.agent_token, aud=ORIGIN, claims={"x": "é"}, proofs=["p"]
    )
    result = Verifier(
        recipient=Recipient(origin=ORIGIN),
        keys=pinned_keys(support.pins(provider)),
        ascriptions=support.ascription_pins(),
        store=OneProcessMemoryStore(),
    ).verify(created.bundle)
    assert isinstance(result, Valid), result
    assert result.record.agent == issued.agent_id and result.record.act_digest == created.act_digest


def test_g8_none_counts_as_left_out() -> None:
    issued = issue_agent_token(
        signer=PROVIDER,
        issuer=ISSUER,
        kid=KID,
        agent_public_jwk=AGENT.public_jwk, ascription_domain=support.DOMAIN,
        agent_id=None,
        lifetime_seconds=None,
    )
    token = json.loads(payload(issued.agent_token))
    assert token["exp"] - token["iat"] == 3600
    created = create_act(
        signer=AGENT,
        agent_token=issued.agent_token,
        aud=ORIGIN,
        claims=None,
        proofs=None,
        nonce=None,
        lifetime_seconds=None,
    )
    act = json.loads(payload(json.loads(created.bundle)["signed_act"]))
    assert act["exp"] - act["iat"] == 120


def payload(jws: str) -> str:
    return b64url_decode(jws.split(".")[1]).decode()


def test_member_order_is_rule_c5() -> None:
    bundle = json.loads(support.act(claims={"b": 1, "a": "é"}, proofs=["p"], nonce="n"))
    assert list(bundle) == ["signed_act", "agent_token", "proofs"]
    text = payload(bundle["signed_act"])
    assert list(json.loads(text)) == [
        "iss", "aud", "ascription", "iat", "exp", "jti", "nonce", "proof_digests", "b", "a",
    ]  # fmt: skip
    assert text.endswith('"b":1,"a":"é"}') and support.act() == support.act()


def test_token_is_a1_and_every_call_names_a_new_agent() -> None:
    def issue() -> Any:
        return issue_agent_token(
            signer=PROVIDER, issuer=ISSUER, kid=KID, agent_public_jwk=AGENT.public_jwk, ascription_domain=support.DOMAIN
        )

    first, second = issue(), issue()
    claims = json.loads(payload(first.agent_token))
    assert list(claims) == ["iss", "dwk", "sub", "cnf", "ascription_domain", "jti", "iat", "exp"]
    assert json.dumps(claims["cnf"]) == json.dumps({"jwk": dict(AGENT.public_jwk)})
    assert claims["exp"] - claims["iat"] == 3600 and first.agent_id != second.agent_id
    assert len(first.agent_id.removeprefix("aauth:").partition("@")[0]) == 22


@pytest.mark.parametrize("alg", ALGS)
def test_o1_the_agent_key_is_written_in_the_order_of_o4(alg: str) -> None:
    backwards = dict(reversed(list(support.signer(alg, "agent").public_jwk.items())))
    issued = issue_agent_token(signer=PROVIDER, issuer=ISSUER, kid=KID, agent_public_jwk=backwards, ascription_domain=support.DOMAIN)
    assert tuple(json.loads(payload(issued.agent_token))["cnf"]["jwk"]) == own_members(alg)


def test_a_renewed_token_keeps_the_agent_s_identifier() -> None:
    def issue(agent_id: str | None) -> Any:
        return issue_agent_token(
            signer=PROVIDER,
            issuer=ISSUER,
            kid=KID,
            agent_public_jwk=AGENT.public_jwk, ascription_domain=support.DOMAIN,
            agent_id=agent_id,
        )

    first = issue(None)
    second = issue(first.agent_id)
    assert second.agent_id == first.agent_id and second.agent_token != first.agent_token
    assert json.loads(payload(second.agent_token))["sub"] == first.agent_id


def test_c11_judges_nothing_by_a_recipient_s_clock_or_policy() -> None:
    """A slow clock, a long lifetime, an `nbf` ahead: a recipient may still accept such a token."""
    for change in (
        {"iat": NOW + 9999, "exp": NOW + 10000},
        {"exp": NOW + 10**6},
        {"nbf": NOW + 9999},
    ):
        token = support.raw_jws(PROVIDER, support.TOKEN_HEADER, support.token_payload(**change))
        assert support.act(agent_token=token)


@pytest.mark.parametrize(
    "change",
    [{"nbf": "1"}, {"nbf": True}, {"nbf": None}, {"iat": None}, {"iat": True}, {"exp": "1"}, {"exp": NOW}, {"sub": 7}, {"dwk": None}],
    ids=repr,
)
def test_c11_a_token_every_recipient_refuses_is_malformed(change: dict[str, Any]) -> None:
    token = support.raw_jws(PROVIDER, support.TOKEN_HEADER, support.token_payload(**change))
    with pytest.raises(AscriptionError) as caught:
        support.act(agent_token=token)
    assert caught.value.code == "token.malformed"


@dataclasses.dataclass
class Fake:
    alg: str
    public_jwk: dict[str, Any]
    signature: Any = bytes(64)

    def sign(self, data: bytes, /) -> Any:
        if isinstance(self.signature, Exception):
            raise self.signature
        return self.signature


JWK = dict(AGENT.public_jwk)
RESERVED = (
    "iss", "aud", "iat", "exp", "jti", "ascription", "nonce", "proof_digests", "thread", "in_reply_to",
    "ascription_domain",
)  # fmt: skip


def test_c3_the_error_for_a_mark_in_an_act_says_where_it_belongs() -> None:
    with pytest.raises(AscriptionError, match="belongs in the provider's token"):
        support.act(claims={"ascription_domain": support.DOMAIN})


def test_c3_other_wire_names_are_free_for_an_application() -> None:
    claims = dict.fromkeys(_names.WIRE_NAMES, 1)
    for name in RESERVED:
        claims.pop(name, None)
    assert claims.keys() == {
        "ascription-act+jwt", "signed_act", "agent_token", "proofs", "aauth-1.0-draft-00",
    }  # fmt: skip
    act = json.loads(payload(json.loads(support.act(claims=claims))["signed_act"]))
    assert act.items() >= claims.items()


@pytest.mark.parametrize(
    ("change", "code"),
    [
        *(({"claims": {n: 1}}, "input.reserved-claim") for n in RESERVED),
        ({"claims": {"a": "\ud800"}}, "input.claims"),
        ({"claims": {"a": [float("nan")]}}, "input.claims"),
        ({"claims": {"a": object()}}, "input.claims"),
        ({"claims": {"\ud800": 1}}, "input.claims"),
        ({"claims": {"a": json.loads("[" * 33 + "]" * 33)}}, "input.claims"),
        ({"claims": [1]}, "input.claims"),
        ({"aud": [ORIGIN]}, "input.aud"),
        ({"aud": "\ud800"}, "input.aud"),
        ({"proofs": "p"}, "input.proofs"),
        ({"proofs": ["\ud800"]}, "input.proofs"),
        ({"proofs": [7]}, "input.proofs"),
        ({"proofs": 7}, "input.proofs"),
        ({"nonce": 1}, "input.nonce"),
        ({"nonce": "\ud800"}, "input.nonce"),
        ({"lifetime_seconds": 301}, "input.lifetime"),
        ({"lifetime_seconds": 0}, "input.lifetime"),
        ({"lifetime_seconds": True}, "input.lifetime"),
        ({"now": lambda: NOW + 3600}, "token.expired"),
        *(({"now": lambda bad=bad: bad}, "input.clock") for bad in (NOW + 0.5, float(NOW), None, True, 2**53, -(2**53), 10**400)),
        ({"now": lambda: 1 // 0}, "input.clock"),
        ({"now": NOW}, "input.options"),
        ({"agent_token": "x"}, "token.malformed"),
        ({"signer": PROVIDER}, "signer.not-token-key"),
        ({"signer": Fake("Ed25519", JWK)}, "signer.signature"),
        ({"signer": Fake("Ed25519", JWK, "text")}, "signer.signature"),
        ({"signer": Fake("ES256", JWK)}, "signer.key"),
        ({"signer": Fake("Ed25519", JWK, OSError("HSM"))}, "signer.failed"),
        ({"signer": Fake("Ed25519", JWK, b"")}, "signer.signature"),
        ({"signer": None}, "input.options"),
        ({"signer": Fake("Ed25519", {**JWK, "d": "x"})}, "signer.key"),
        ({"signer": Fake("EdDSA", {**JWK, "alg": "EdDSA"})}, "signer.alg"),
    ],
)  # fmt: skip
def test_create_refuses(change: dict[str, Any], code: str) -> None:
    with pytest.raises(AscriptionError) as caught:
        support.act(**change)
    assert caught.value.code == code


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"issuer": ISSUER + "/"}, "input.issuer"),
        ({"issuer": "https://localhost"}, "input.issuer"),
        *(({"ascription_domain": bad}, "input.ascription-domain") for bad in (None, 7, "", "firm", "firm.example\n")),
        ({"kid": ""}, "input.kid"),
        ({"agent_public_jwk": dict(PROVIDER.public_jwk)}, "input.agent-key"),
        ({"agent_public_jwk": {**JWK, "d": "x"}}, "input.agent-key"),
        *(({"agent_public_jwk": {**JWK, name: "x"}}, "input.agent-key") for name in ("kid", "use", "y")),
        ({"now": lambda: NOW + 0.5}, "input.clock"),
        ({"now": NOW}, "input.options"),
        ({"agent_public_jwk": {**JWK, "priv": "x"}}, "input.agent-key"),
        ({"agent_public_jwk": {k: v for k, v in JWK.items() if k != "alg"}}, "input.agent-key"),
        ({"agent_public_jwk": {**JWK, "x": "A" * 43}}, "input.agent-key"),
        *(
            ({"agent_id": bad}, "input.agent-id")
            for bad in (
                "",
                7,
                "aauth:a@other.example",
                "aauth:@operator.example",
                "a@operator.example",
                "aauth:a\n@operator.example",
            )
        ),
        ({"lifetime_seconds": 86401}, "input.lifetime"),
        ({"now": lambda: 2**53 - 3600}, "input.lifetime"),
    ],
)
def test_issue_refuses(change: dict[str, Any], code: str) -> None:
    given: dict[str, Any] = {
        "signer": PROVIDER, "issuer": ISSUER, "kid": KID, "agent_public_jwk": JWK,
        "ascription_domain": support.DOMAIN,
    }  # fmt: skip
    with pytest.raises(AscriptionError) as caught:
        issue_agent_token(**{**given, **change})
    assert caught.value.code == code


@pytest.mark.parametrize("signature", [bytes(64), b"", AGENT.sign(b"other bytes"), "text"])
def test_c9_a_faulty_signer_puts_no_token_into_the_world(signature: Any) -> None:
    faulty = Fake("Ed25519", dict(PROVIDER.public_jwk), signature)
    with pytest.raises(AscriptionError) as caught:
        issue_agent_token(signer=faulty, issuer=ISSUER, kid=KID, agent_public_jwk=JWK, ascription_domain=support.DOMAIN)
    assert caught.value.code == "signer.signature"


def test_no_key_material_in_a_repr() -> None:
    result = Verifier(
        recipient=Recipient(origin=ORIGIN),
        keys=pinned_keys(support.pins()),
        ascriptions=support.ascription_pins(),
        store=OneProcessMemoryStore(now=lambda: NOW),
        now=lambda: NOW,
    ).verify(support.act())
    assert "SYNTHETIC-op-key-1" not in repr(result)


# --- attach_proofs (C7)


def test_attach_appends_and_changes_nothing_else() -> None:
    signed = support.act(proofs=["a"])
    data = attach_proofs(signed, ["é", "a", "b", "b"])
    old, new = json.loads(signed), json.loads(data)
    assert new == {**old, "proofs": ["a", "é", "b"]}
    # A new bundle differs only in its last member.
    assert data == signed.removesuffix(b'"a"]}') + '"a","é","b"]}'.encode()
    assert attach_proofs(data, ["b"]) == data and attach_proofs(signed, []) == signed


def test_attach_creates_the_member_only_if_there_is_a_proof() -> None:
    signed = support.act()
    assert attach_proofs(signed, []) == signed
    assert attach_proofs(signed, ["p"]) == signed[:-1] + b',"proofs":["p"]}'


def test_attach_allows_32_proofs_in_all() -> None:
    signed = support.act(proofs=["first"])
    more = [f"p{number}" for number in range(31)]
    assert len(json.loads(attach_proofs(signed, more))["proofs"]) == 32
    assert attach_proofs(signed, [*more, "first"]) == attach_proofs(signed, more)
    with pytest.raises(AscriptionError) as caught:
        attach_proofs(signed, [*more, "one more"])
    assert caught.value.code == "input.proofs"


ACT = json.loads(support.act())["signed_act"]
OTHER_ACT = support.raw_jws(PROVIDER, support.ACT_HEADER, b"not JSON")
OTHER_TOKEN = support.token(now=NOW - 5)


@pytest.mark.parametrize("proofs", ["p", b"p", None, [1], [None], ["\ud800"], [ACT], [support.token()], [OTHER_ACT], [OTHER_TOKEN]])
def test_attach_refuses_a_proof(proofs: Any) -> None:
    with pytest.raises(AscriptionError) as caught:
        attach_proofs(support.act(), proofs)
    assert caught.value.code == "input.proofs"


@pytest.mark.parametrize(
    "bundle",
    [
        "{}",
        b"",
        b"[]",
        b"{}",
        b'{"signed_act":"a"}',
        b'{"signed_act":"a","agent_token":1}',
        b'{"signed_act":"a","agent_token":"t","agent_token":"t"}',
        b'{"signed_act":"a","agent_token":"t","other":1}',
        b'{"signed_act":"a","agent_token":"t","proofs":"p"}',
        b'{"signed_act":"a","agent_token":"t","proofs":[1]}',
        b'{"signed_act":"a","agent_token":"t","proofs":null}',
        b'\xef\xbb\xbf{"signed_act":"a","agent_token":"t"}',
    ],
)
def test_attach_refuses_a_bundle(bundle: Any) -> None:
    with pytest.raises(AscriptionError) as caught:
        attach_proofs(bundle, ["p"])
    assert caught.value.code == "input.bundle"


@pytest.mark.parametrize("proof", [support.token(), OTHER_ACT, OTHER_TOKEN])
def test_create_refuses_what_is_never_a_proof(proof: str) -> None:
    with pytest.raises(AscriptionError) as caught:
        support.act(proofs=["p", proof])
    assert caught.value.code == "input.proofs"


def test_create_refuses_more_than_32_proofs() -> None:
    support.act(proofs=[str(number) for number in range(32)])
    with pytest.raises(AscriptionError) as caught:
        support.act(proofs=[str(number) for number in range(33)])
    assert caught.value.code == "input.proofs"


class Counting:
    def __init__(self, signer: Any) -> None:
        self.alg, self.public_jwk, self.inner, self.calls = signer.alg, signer.public_jwk, signer, 0

    def sign(self, data: bytes, /) -> bytes:
        self.calls += 1
        return bytes(self.inner.sign(data))


@pytest.mark.parametrize("alg", ALGS)
def test_size_limit_is_exact_and_checked_before_signing(alg: str) -> None:
    signer = Counting(support.signer(alg, "agent"))
    token = support.token(agent=signer)

    def size(length: int, **change: Any) -> int:
        proofs = ["p" * length]
        return len(support.act(signer=signer, agent_token=token, proofs=proofs, **change))

    # A proof's digest has one length, so the bundle grows one byte with each byte of the proof.
    most = 262144 - size(0)
    assert size(most) == 262144 and signer.calls == 2
    with pytest.raises(AscriptionError) as caught:
        size(most + 1)
    assert caught.value.code == "input.too-large" and signer.calls == 2


def test_attach_size_limit() -> None:
    signed = support.act(proofs=["p"])
    most = 262144 - len(attach_proofs(signed, ["q"])) + 1
    assert len(attach_proofs(signed, ["q" * most])) == 262144
    with pytest.raises(AscriptionError) as caught:
        attach_proofs(signed, ["q" * (most + 1)])
    assert caught.value.code == "input.too-large"


def test_an_algorithm_the_library_lacks(monkeypatch: pytest.MonkeyPatch) -> None:
    for module in ("signer", "_algorithms"):
        monkeypatch.setattr(f"ascription.{module}.AVAILABLE", frozenset({"Ed25519", "ES256"}))
    signer = support.signer("ML-DSA-44", "agent")
    with pytest.raises(AscriptionError) as caught:
        support.token(provider=signer)
    assert caught.value.code == "signer.alg-unavailable"
    with pytest.raises(AscriptionError) as caught:
        support.token(agent=signer)
    assert caught.value.code == "input.agent-key"


def test_c10_the_clock_is_read_once_and_used() -> None:
    readings = iter([NOW, NOW + 50])
    issued = issue_agent_token(
        signer=PROVIDER, issuer=ISSUER, kid=KID, agent_public_jwk=JWK, ascription_domain=support.DOMAIN, now=lambda: next(readings)
    )
    claims = json.loads(payload(issued.agent_token))
    assert (claims["iat"], claims["exp"]) == (NOW, NOW + 3600)
    created = create_act(
        signer=AGENT, agent_token=issued.agent_token, aud=ORIGIN, now=lambda: next(readings)
    )
    act = json.loads(payload(json.loads(created.bundle)["signed_act"]))
    assert (act["iat"], act["exp"]) == (NOW + 50, NOW + 170)


@pytest.mark.parametrize("alg", ALGS)
def test_a_signer_s_own_jwk_has_the_member_order_of_o4(alg: str) -> None:
    assert tuple(support.signer(alg, "agent").public_jwk) == own_members(alg)


# --- make_key_file (O3 to O6)

URI = "https://keys.example/a/jwks.json"


def published(alg: str = "Ed25519", kid: str = "k") -> dict[str, Any]:
    return {"kid": kid, **support.signer(alg, "provider").public_jwk}


@pytest.mark.parametrize("alg", ALGS)
def test_a_written_key_file_can_be_pinned(alg: str) -> None:
    written = make_key_file(issuer=ISSUER, jwks_uri=URI, keys=[published(alg, KID)])
    assert json.loads(written.metadata) == {"issuer": ISSUER, "jwks_uri": URI}
    signer = support.signer(alg, "provider")
    check = Verifier(
        recipient=Recipient(origin=ORIGIN),
        keys=pinned_keys({ISSUER: json.loads(written.key_set)["keys"]}),
        ascriptions=support.ascription_pins(),
        store=OneProcessMemoryStore(now=lambda: NOW),
        now=lambda: NOW,
    )
    assert check.verify(support.act(agent_token=support.token(provider=signer))).valid


def test_an_ml_dsa_key_is_published_without_ml_dsa_code(monkeypatch: pytest.MonkeyPatch) -> None:
    keys = [published("ML-DSA-65")]
    monkeypatch.setattr("ascription._algorithms.AVAILABLE", frozenset({"Ed25519", "ES256"}))
    written = make_key_file(issuer=ISSUER, jwks_uri=URI, keys=keys)
    assert list(json.loads(written.key_set)["keys"][0]) == ["kty", "alg", "pub", "kid"]
    short = {**keys[0], "pub": keys[0]["pub"][:-4]}
    with pytest.raises(AscriptionError):
        make_key_file(issuer=ISSUER, jwks_uri=URI, keys=[short])


@pytest.mark.parametrize(
    "keys",
    [
        None,
        {},
        "keys",
        ["key"],
        [{}],
        [{**published(), "kid": 7}],
        [{**published(), "kid": "\ud800"}],
        [dict(AGENT.public_jwk)],
        [{**published(), "alg": "EdDSA"}],
        [{k: v for k, v in published().items() if k != "alg"}],
        [{**published(), "crv": "Ed448"}],
        [{**published("ES256"), "x": published("ES256")["y"]}],
        [{**published("ML-DSA-44"), "priv": "AA"}],
        [published(), published()],
    ],
)
def test_make_key_file_refuses_keys(keys: Any) -> None:
    with pytest.raises(AscriptionError) as caught:
        make_key_file(issuer=ISSUER, jwks_uri=URI, keys=keys)
    assert caught.value.code == "input.keys"


@pytest.mark.parametrize("uri", [None, "", ISSUER, ISSUER + "/", ISSUER + ":8443/k", ISSUER + "/../k"])
def test_make_key_file_refuses_a_jwks_uri(uri: Any) -> None:
    with pytest.raises(AscriptionError) as caught:
        make_key_file(issuer=ISSUER, jwks_uri=uri, keys=[])
    assert caught.value.code == "input.jwks-uri"


def test_a_key_of_another_algorithm_is_signer_alg() -> None:
    p384 = ec.derive_private_key(5, ec.SECP384R1())  # SYNTHETIC
    for key, code in ((p384, "signer.alg"), ("key", "signer.key"), (None, "signer.key")):
        with pytest.raises(AscriptionError) as caught:
            signer_from_private_key(key)  # type: ignore[arg-type]
        assert caught.value.code == code


# --- the ascription domain


def test_o1_the_mark_has_no_default() -> None:
    given: dict[str, Any] = {
        "signer": PROVIDER, "issuer": ISSUER, "kid": KID, "agent_public_jwk": JWK,
    }  # fmt: skip
    with pytest.raises(TypeError):
        issue_agent_token(**given)


def test_an_act_in_a_firm_s_name_from_end_to_end() -> None:
    issued = issue_agent_token(
        signer=PROVIDER, issuer=ISSUER, kid=KID, agent_public_jwk=JWK, ascription_domain="firm.example"
    )
    first = create_act(signer=AGENT, agent_token=issued.agent_token, aud=ORIGIN)
    answer = create_act(
        signer=AGENT,
        agent_token=issued.agent_token,
        aud=ORIGIN,
        thread=first.act_digest,
        in_reply_to=first.act_digest,
        lifetime_seconds=600,
        recipient_max_act_lifetime_seconds=600,
    )

    def check(policy: Policy) -> Any:
        return Verifier(
            recipient=Recipient(origin=ORIGIN),
            keys=pinned_keys(support.pins()),
            ascriptions=support.ascription_pins("firm.example"),
            store=OneProcessMemoryStore(),
            policy=policy,
        ).verify(answer.bundle)

    assert check(Policy()).reason == "step5.lifetime"
    record = check(Policy(max_act_lifetime_seconds=600)).record
    assert (record.provider, record.ascription) == ("operator.example", "firm.example")
    assert record.thread == record.in_reply_to == first.act_digest


def test_c13_the_second_argument_is_the_limit() -> None:
    longest = 2**53 - 1
    assert support.act(lifetime_seconds=300, recipient_max_act_lifetime_seconds=longest)
    for bad in (True, 0, -1, 600.0, "600", longest + 1):
        with pytest.raises(AscriptionError) as caught:
            support.act(recipient_max_act_lifetime_seconds=bad)
        assert caught.value.code == "input.lifetime"


def test_o1_the_largest_exp_of_a_token() -> None:
    issued = issue_agent_token(
        signer=PROVIDER,
        issuer=ISSUER,
        kid=KID,
        agent_public_jwk=JWK,
        ascription_domain=support.DOMAIN,
        now=lambda: 2**53 - 3601,
    )
    assert json.loads(payload(issued.agent_token))["exp"] == 2**53 - 1


def test_a_written_ascription_file_names_what_was_given() -> None:
    entry: Any = {"provider": "operator.example", "type": TYPE_AAUTH}
    written = make_ascription_file(domain="firm.example", types=(entry,))
    assert json.loads(written.file) == {"domain": "firm.example", "types": [entry]}
