"""What the vectors do not cover: bounds, silent points, stores, evaluators, async, results."""

from __future__ import annotations

import asyncio
import dataclasses
import json
import threading
from typing import Any

import pytest
import support
from support import ACT_HEADER, AGENT, NOW, PROVIDER, ORIGIN, TOKEN_HEADER, raw_jws

from ascription import (
    TYPE_AAUTH,
    AscriptionError,
    AscriptionPin,
    AsyncVerifier,
    Facts,
    Invalid,
    OneProcessMemoryStore,
    PinnedKeys,
    Policy,
    ProofContext,
    Recipient,
    Result,
    Valid,
    Verifier,
    _silent,
    attach_proofs,
    pinned_ascriptions,
    pinned_keys,
)
from ascription._encoding import b64url_decode, b64url_encode


def verifier(**change: Any) -> Verifier:
    given: dict[str, Any] = {
        "recipient": Recipient(origin=ORIGIN),
        "keys": pinned_keys(support.pins()),
        "ascriptions": support.ascription_pins(),
        "store": OneProcessMemoryStore(now=lambda: NOW),
        "now": lambda: NOW,
    }
    return Verifier(**{**given, **change})


def check_act(header: Any = None, **claims: Any) -> Result:
    text = raw_jws(AGENT, header or ACT_HEADER, support.act_payload(**claims))
    return verifier().verify(support.bundle(text))


def check_token(header: Any = None, payload: Any = None) -> Result:
    act = raw_jws(AGENT, ACT_HEADER, support.act_payload())
    token = raw_jws(PROVIDER, header or TOKEN_HEADER, payload or support.token_payload())
    return verifier().verify(support.bundle(act, token))


def reason(result: Result) -> str:
    assert isinstance(result, Invalid), result
    return result.reason


def test_valid_result() -> None:
    result = verifier().verify(support.act(claims={"n": 9007199254740993, "deep": {"a": [1]}}))
    assert isinstance(result, Valid)
    assert result.tier == "provider alone" and result.notes == ()
    assert result.payload["n"] == 9007199254740993
    assert json.loads(result.payload_bytes)["deep"] == {"a": [1]}
    assert result.provider_key["kid"] == support.KID
    with pytest.raises(TypeError):
        result.payload["deep"]["a"] = 1  # type: ignore[index]
    assert list(result.record.to_dict()) == [
        "act_digest", "agent", "provider", "ascription", "type", "delegators", "verified_at",
    ]  # fmt: skip


def test_an_invalid_result_carries_nothing_else() -> None:
    result = check_act(aud="https://other.example")
    assert dataclasses.asdict(result) == {"valid": False, "step": 5, "reason": "step5.aud"}


# --- the silent points, by the number in `_silent.py`


def test_1_fractional_times_are_binary64() -> None:
    header = json.dumps(ACT_HEADER).encode()
    payload = json.dumps(support.act_payload()).replace(f"{NOW + 120}", f"{NOW + 300}.0000001")
    assert verifier().verify(support.bundle(raw_jws(AGENT, header, payload.encode()))).valid
    assert reason(check_act(exp=NOW + 300.001)) == "step5.lifetime"


def test_2_unused_bits() -> None:
    text = support.act().decode()
    act = json.loads(text)["signed_act"]
    # 64 bytes are 86 characters: the last one has four unused bits, all zero.
    changed = act[:-1] + chr(ord(act[-1]) + 1)
    assert reason(verifier().verify(text.replace(act, changed).encode())) == "step1.act-jws"


def test_4_nbf_binds_the_token_only() -> None:
    assert reason(check_token(payload=support.token_payload(nbf=NOW + 61))) == "step2.nbf"
    assert reason(check_token(payload=support.token_payload(nbf="1"))) == "step2.nbf"
    assert check_token(payload=support.token_payload(nbf=NOW + 60)).valid
    assert check_act(nbf=NOW + 9999).valid


def test_6_duplicates_at_depth() -> None:
    payload = json.dumps(support.act_payload(x="@")).replace('"@"', '{"a":1,"a":1}').encode()
    assert reason(verifier().verify(support.bundle(raw_jws(AGENT, ACT_HEADER, payload)))) == "step1.act-jws"


def test_7_byte_order_mark() -> None:
    assert reason(verifier().verify(b"\xef\xbb\xbf" + support.act())) == "step1.bundle-json"


def test_8_token_jti_and_ps_are_not_checked() -> None:
    payload = support.token_payload(ps=7)
    del payload["jti"]
    assert check_token(payload=payload).valid


def test_9_other_members_are_ignored() -> None:
    assert check_act(header={**ACT_HEADER, "x5t": "a"}).valid
    assert check_token(header={**TOKEN_HEADER, "jwk": {}, "x5c": []}).valid
    key = {**PROVIDER.public_jwk, "kid": support.KID, "use": "enc", "key_ops": []}
    assert verifier(keys=pinned_keys({support.ISSUER: [key]})).verify(support.act()).valid


@pytest.mark.parametrize("value", [False, True, None])
def test_b64_in_either_header_is_refused(value: Any) -> None:
    assert reason(check_act(header={**ACT_HEADER, "b64": value})) == "step1.act-header"
    assert reason(check_token(header={**TOKEN_HEADER, "b64": value})) == "step1.token-header"


def test_the_sum_of_now_and_the_skew_is_binary64() -> None:
    """2^53 - 1 + 4 rounds to 2^53 + 4. The act is long expired, so the token passing shows at step 5."""
    late = 2**53 + 4
    for iat, expected in ((late, "step5.exp"), (late + 2, "step2.iat")):
        payload = support.token_payload(iat=iat, exp=iat + 100)
        data = support.bundle(
            raw_jws(AGENT, ACT_HEADER, support.act_payload()), raw_jws(PROVIDER, TOKEN_HEADER, payload)
        )
        check = verifier(now=lambda: 2**53 - 1, policy=Policy(skew_seconds=4))
        assert reason(check.verify(data)) == expected


def test_10_bounds() -> None:
    size = len(support.act())
    assert verifier(policy=Policy(max_bundle_bytes=size)).verify(support.act()).valid
    small = verifier(policy=Policy(max_bundle_bytes=size - 1))
    assert reason(small.verify(support.act())) == "step1.bundle-size"
    assert verifier().verify(support.act(proofs=["p"] * 32)).valid
    assert reason(verifier().verify(support.with_raw_proofs(["p"] * 33))) == "step1.proofs-count"


def test_12_act_and_token_times_are_not_compared() -> None:
    payload = support.token_payload(iat=NOW + 30, exp=NOW + 31)
    assert check_token(payload=payload).valid


@pytest.mark.parametrize("value", [True, False, None, "1797000100", [NOW]])
@pytest.mark.parametrize("name", ["iat", "exp"])
def test_a_time_is_a_number(name: str, value: object) -> None:
    assert reason(check_act(**{name: value})) == "step5.times"
    assert reason(check_token(payload=support.token_payload(**{name: value}))) == "step2.times"


@pytest.mark.parametrize(
    ("data", "code"),
    [
        (b"\xff", "step1.bundle-utf8"),
        (b'{"a":"\xed\xa0\x80"}', "step1.bundle-utf8"),
        (b'{"a":"\\ud800"}', "step1.bundle-json"),
        (b"[]", "step1.bundle-not-object"),
    ],
)
def test_bundle_codes(data: bytes, code: str) -> None:
    assert reason(verifier().verify(data)) == code


# --- usage and configuration


@pytest.mark.parametrize("value", ["{}", {"a": 1}, None, [1]])
def test_only_bytes_are_accepted(value: Any) -> None:
    with pytest.raises(AscriptionError):
        verifier().verify(value)


@pytest.mark.parametrize("data", [b"", b"\x00", b"[]", b"null", b"1", b'""', b"{}", b"\xff" * 99])
def test_never_raises_for_a_bad_bundle(data: bytes) -> None:
    assert verifier().verify(data).valid is False


@pytest.mark.parametrize(
    ("build", "code"),
    [
        (lambda: Recipient(), "config.recipient"),
        (lambda: Recipient(group_ids=["https://chat.example/g"]), "config.recipient"),
        (lambda: Recipient(origin=ORIGIN + "/"), "config.recipient"),
        (lambda: Recipient(agent_id="agent"), "config.recipient"),
        (lambda: Recipient(origin=ORIGIN, group_ids="https://chat.example/g"), "config.recipient"),
        (lambda: Policy(accept="operator.example"), "config.policy"),  # type: ignore[arg-type]
        (lambda: Policy(act_algs=["SLH-DSA-SHA2-128s"]), "config.alg-not-implemented"),
        (lambda: Policy(token_algs=["EdDSA"]), "config.alg-not-implemented"),
        (lambda: Policy(skew_seconds=-1), "config.policy"),
        (lambda: Policy(skew_seconds=float("nan")), "config.policy"),
        (lambda: Policy(max_proofs=True), "config.policy"),
        (lambda: pinned_keys({ORIGIN: AGENT.public_jwk}), "config.keys"),  # type: ignore[dict-item]
        (lambda: pinned_keys({ORIGIN: [{"n": float("inf")}]}), "config.keys"),
        (lambda: verifier(recipient=ORIGIN), "config.recipient"),
        (lambda: verifier(keys={}), "config.keys"),
        (lambda: verifier(ascriptions={}), "config.ascriptions"),
        (lambda: pinned_ascriptions([]), "config.ascriptions"),  # type: ignore[arg-type]
        (lambda: pinned_ascriptions({7: []}), "config.ascriptions"),  # type: ignore[dict-item]
        (lambda: pinned_ascriptions({"firm.example": "pair"}), "config.ascriptions"),  # type: ignore[dict-item]
        (lambda: PinnedKeys({ORIGIN: (7,)}), "config.keys"),  # type: ignore[dict-item]
        (lambda: verifier(store=None), "config.store"),
        (lambda: OneProcessMemoryStore(now=5), "config.options"),  # type: ignore[arg-type]
        (lambda: verifier(policy={}), "config.policy"),
        (lambda: verifier(policy=None), "config.policy"),
        (lambda: verifier(now=5), "config.options"),
        (lambda: Policy(skew_seconds=10**400), "config.policy"),
        (lambda: Recipient(agent_id="aauth:a@localhost"), "config.recipient"),
        (lambda: verifier(proof_evaluators=5), "config.evaluators"),
        (lambda: verifier(proof_evaluators=[5]), "config.evaluators"),
    ],
)
def test_bad_configuration_raises(build: Any, code: str) -> None:
    with pytest.raises(AscriptionError) as caught:
        build()
    assert caught.value.code == code


def test_g8_none_counts_as_left_out() -> None:
    assert Recipient(origin=ORIGIN, agent_id=None, group_ids=None) == Recipient(origin=ORIGIN)
    check = verifier(proof_evaluators=None, store=OneProcessMemoryStore(now=lambda: NOW))
    assert check.verify(support.act()).valid
    assert not verifier(now=None).verify(b"{}").valid


@pytest.mark.parametrize("name", [member.name for member in dataclasses.fields(Policy)])
def test_p5_a_policy_setting_given_as_none_is_refused(name: str) -> None:
    nothing: dict[str, Any] = {name: None}
    with pytest.raises(AscriptionError) as caught:
        Policy(**nothing)
    assert caught.value.code == "config.policy"


@pytest.mark.parametrize("build", [Policy, Recipient, verifier])
def test_g8_an_unknown_option_is_refused(build: Any) -> None:
    with pytest.raises(TypeError):
        build(requireNonce=True)


# --- the provider, the ascription domain and the two kinds of pin


OTHER_CASE = TYPE_AAUTH.upper()  # built from the name, so that it is never the name itself
assert OTHER_CASE != TYPE_AAUTH
FIRM = {"domain": "firm.example", "type": "aauth-1.0-draft-00"}
_BAD_CLAIMS: tuple[Any, ...] = (
    None, "operator.example", [], {}, {**FIRM, "x": 1}, {"domain": "firm.example"},
    {**FIRM, "type": 7}, {**FIRM, "domain": None},
)  # fmt: skip


def check_firm(**change: Any) -> Result:
    """An act in a firm's name, its agent vouched for by a platform."""
    token = raw_jws(PROVIDER, TOKEN_HEADER, support.token_payload(**{"ascription_domain": "firm.example"}))
    act = raw_jws(AGENT, ACT_HEADER, support.act_payload(ascription=FIRM))
    given = {"ascriptions": support.ascription_pins("firm.example"), **change}
    return verifier(**given).verify(support.bundle(act, token))


def test_a_result_names_the_provider_the_ascription_domain_and_the_pin() -> None:
    result = check_firm()
    assert isinstance(result, Valid)
    assert result.record.provider == "operator.example" and result.record.ascription == "firm.example"
    assert result.record.type == TYPE_AAUTH and result.tier == "provider alone"
    assert result.ascription_pin == AscriptionPin("firm.example", "operator.example", TYPE_AAUTH)


def test_w4_neither_pin_gives_the_other() -> None:
    assert reason(check_firm(ascriptions=pinned_ascriptions({}))) == "step2.ascription-file"
    own = support.ascription_pins()
    assert reason(check_firm(ascriptions=own)) == "step2.ascription-file"
    assert reason(check_firm(keys=pinned_keys({}))) == "step2.token-invalid"


def test_n19_a_provider_that_is_never_fetched_needs_pinned_keys() -> None:
    issuer, provider = "https://agents.localhost", "agents.localhost"
    sub = f"aauth:Qm7tX2vR9cLp4ZsW8nKd3A@{provider}"
    data = support.bundle(
        raw_jws(AGENT, ACT_HEADER, support.act_payload(iss=sub)),
        raw_jws(PROVIDER, TOKEN_HEADER, support.token_payload(iss=issuer, sub=sub)),
    )
    held = support.ascription_pins(provider=provider)
    assert reason(verifier(ascriptions=held).verify(data)) == "step2.never-fetched-provider"
    keys = {issuer: support.pins()[support.ISSUER]}
    assert verifier(ascriptions=held, keys=pinned_keys(keys)).verify(data).valid
    empty = verifier(ascriptions=held, keys=pinned_keys({issuer: []}))
    assert reason(empty.verify(data)) == "step2.pinned-no-keys"


def test_v9_the_ascription_claim_is_judged_before_the_conversation_claims() -> None:
    assert reason(check_act(ascription=7, **{"thread": 7})) == "step1.ascription-claim"
    claims = {"thread": 7, "proof_digests": 7}
    assert reason(check_act(**claims)) == "step1.conversation-claim"


def test_thread_and_reply_are_in_the_record_only_when_claimed() -> None:
    claims = {"in_reply_to": "A" * 43}
    result = check_act(**claims)
    assert isinstance(result, Valid) and result.record.thread is None
    assert list(result.record.to_dict())[-2:] == ["in_reply_to", "verified_at"]
    result = check_act(**{**claims, "thread": "E" + "A" * 42})
    assert isinstance(result, Valid)
    assert list(result.record.to_dict())[-3:] == ["thread", "in_reply_to", "verified_at"]
    for bad in (None, "", "A" * 42, "A" * 42 + "B", ["A" * 43], 7):
        assert reason(check_act(**{"thread": bad})) == "step1.conversation-claim"
        assert reason(check_act(**{"in_reply_to": bad})) == "step1.conversation-claim"


@pytest.mark.parametrize(
    ("claim", "code"),
    [
        *((c, "step1.ascription-claim") for c in _BAD_CLAIMS),
        *(({**FIRM, "domain": d}, "step1.ascription-domain") for d in ("", "firm", "Firm.example", "firm.example.", "firm.example\n", "https://firm.example", "firm.example:443", "1.2.3.4")),
        *(({**FIRM, "type": t}, "step1.ascription-type") for t in ("", OTHER_CASE, "aauth-1.0-draft-00 ")),
    ],
    ids=repr,
)  # fmt: skip
def test_n17_the_ascription_claim(claim: Any, code: str) -> None:
    assert reason(check_act(ascription=claim)) == code


def test_policy_and_pins_are_copies() -> None:
    """What the caller changes later changes no check."""
    entry: Any = {"provider": "other.example"}
    pairs: Any = [{"provider": "operator.example", "type": TYPE_AAUTH}]
    policy, pins = Policy(accept=[entry]), pinned_ascriptions({"operator.example": pairs})
    entry.clear()
    pairs.clear()
    assert reason(verifier(policy=policy).verify(support.act())) == "step2.policy"
    assert verifier(ascriptions=pins).verify(support.act()).valid


def test_an_evaluator_is_told_the_provider_the_type_and_the_ascription_domain() -> None:
    seen: list[ProofContext] = []
    token = raw_jws(PROVIDER, TOKEN_HEADER, support.token_payload(**{"ascription_domain": "firm.example"}))
    check = verifier(
        ascriptions=support.ascription_pins("firm.example"),
        proof_evaluators=[lambda proof, context: seen.append(context)],
    )
    assert check.verify(support.act(agent_token=token, proofs=["p"])).valid
    assert (seen[0].provider, seen[0].ascription) == ("operator.example", "firm.example")
    assert seen[0].type == TYPE_AAUTH


@pytest.mark.parametrize("name", ["keys", "ascriptions", "store", "recipient"])
def test_g8_a_required_argument_has_no_default(name: str) -> None:
    given: dict[str, Any] = {
        "recipient": Recipient(origin=ORIGIN),
        "keys": pinned_keys({}),
        "ascriptions": pinned_ascriptions({}),
        "store": OneProcessMemoryStore(),
    }
    Verifier(**given)
    del given[name]
    with pytest.raises(TypeError):
        Verifier(**given)


# --- the store


class BrokenStore:
    def __init__(self, answer: object = None, live: object = True) -> None:
        self.answer, self.live, self.calls = answer, live, 0

    def nonce_is_live(self, nonce: str) -> Any:
        if isinstance(self.live, Exception):
            raise self.live
        return self.live

    def commit(self, **_: object) -> Any:
        self.calls += 1
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


@pytest.mark.parametrize("answer", [OSError("down"), None, True, 1, "ok", b"committed"])
def test_a_failing_store_is_unavailable_and_not_retried(answer: object) -> None:
    store = BrokenStore(answer)
    assert verifier(store=store).verify(support.act()) == Invalid(7, "unavailable.store")
    assert store.calls == 1


def test_a_failing_nonce_read_commits_nothing() -> None:
    for live in (OSError("down"), None, "yes", 1):
        store = BrokenStore("committed", live)
        result = verifier(store=store, policy=Policy(require_nonce=True)).verify(support.act(nonce="n"))
        assert result == Invalid(7, "unavailable.store") and store.calls == 0


def test_an_async_store_in_the_sync_verifier_is_never_taken_for_a_yes() -> None:
    class Async:
        async def nonce_is_live(self, nonce: str) -> bool:
            return True

        async def commit(self, **_: object) -> str:
            return "committed"

    assert reason(verifier(store=Async()).verify(support.act())) == "unavailable.store"


def test_the_store_is_told_the_five_strings_and_a_late_enough_time() -> None:
    seen: dict[str, Any] = {}

    class Spy(BrokenStore):
        def commit(self, **given: object) -> Any:
            seen.update(given)
            return "committed"

    text = raw_jws(AGENT, ACT_HEADER, support.act_payload(exp=NOW + 10.25))
    recipient = Recipient(agent_id="aauth:me@service.example", origin=ORIGIN)
    assert verifier(store=Spy(), recipient=recipient).verify(support.bundle(text)).valid
    assert seen == {
        "replay_key": (
            "aauth:me@service.example",
            "operator.example",
            "aauth-1.0-draft-00",
            support.act_payload()["iss"],
            "SYNTHETIC-1",
        ),
        "keep_until": NOW + 71,
        "nonce": None,
    }


@pytest.mark.parametrize("bad", [7, 7.0, True, None, ["n"], {"n": "n"}], ids=repr)
def test_v9_a_nonce_that_is_no_string(bad: Any) -> None:
    """Required, it is refused before the store is asked. Not required, it is not read."""
    store = OneProcessMemoryStore(now=lambda: NOW)
    store.add_nonce("n")
    data = support.bundle(raw_jws(AGENT, ACT_HEADER, support.act_payload(nonce=bad)))
    strict = verifier(policy=Policy(require_nonce=True), store=BrokenStore("committed"))
    assert reason(strict.verify(data)) == "step5.nonce-type"
    assert verifier(store=store).verify(data).valid and store.nonce_is_live("n")


def test_v9_only_a_signed_act_makes_the_verifier_ask_its_store() -> None:
    class Spy(BrokenStore):
        reads = 0

        def nonce_is_live(self, nonce: str) -> Any:
            self.reads += 1
            return False

    policy, claims = Policy(require_nonce=True), support.act_payload(**{"nonce": "n"})
    stranger = support.signer("Ed25519", "stranger")
    token = raw_jws(stranger, TOKEN_HEADER, support.token_payload())
    for signer, agent_token, code, reads in (
        (stranger, None, "step4.signature", 0),
        (AGENT, token, "step2.token-signature", 0),
        (AGENT, None, "step5.nonce", 1),
    ):
        store = Spy("committed")
        data = support.bundle(raw_jws(signer, ACT_HEADER, claims), agent_token)
        assert reason(verifier(store=store, policy=policy).verify(data)) == code
        assert (store.reads, store.calls) == (reads, 0)


def test_nothing_is_written_before_step_7() -> None:
    store = BrokenStore("committed")
    text = raw_jws(AGENT, ACT_HEADER, support.act_payload(**{"proof_digests": ["A" * 43]}))
    assert reason(verifier(store=store).verify(support.bundle(text))) == "step6.listed-proof-missing"
    assert store.calls == 0


def test_replay_until_exp_plus_skew_then_expired() -> None:
    now = [NOW]
    clock = lambda: now[0]  # noqa: E731
    check = verifier(store=OneProcessMemoryStore(now=clock), now=clock)
    assert check.verify(support.act()).valid
    now[0] = NOW + 119
    assert reason(check.verify(support.act())) == "step7.replay-or-nonce"
    now[0] = NOW + 120
    assert reason(check.verify(support.act())) == "step5.exp"


def test_one_act_offered_by_many_threads_is_accepted_once() -> None:
    check, data = verifier(), support.act()
    results: list[bool] = []
    threads = [
        threading.Thread(target=lambda: results.append(check.verify(data).valid)) for _ in range(16)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] * 15 + [True]


@pytest.mark.parametrize("now", [float("nan"), 1.5, float(NOW), True, 2**53, -(2**53), 10**400, None, "0"])
def test_a_broken_clock_is_not_a_valid_act(now: Any) -> None:
    assert reason(verifier(now=lambda: now).verify(support.act())) == "unavailable.clock"


# --- proof evaluators


USER_KEY = dict(support.signer("Ed25519", "user").public_jwk)


def good(**change: Any) -> Facts:
    """The facts of a standing proof that counts, with some of them changed."""
    given: dict[str, Any] = {
        "verified_for_user": True,
        "user_id": "u",
        "verified_under_key": USER_KEY,
        "named_agent_id": support.act_payload()["iss"],
        "valid_until": NOW + 1,
        "covers_act": True,
        "kind": "standing",
        "bearer": False,
        "issued_for_access": False,
    }
    return Facts(**{**given, **change})


def counted(*evaluators: Any, data: bytes | None = None, **change: Any) -> list[Any]:
    result = verifier(proof_evaluators=evaluators).verify(
        data or support.act(**{"proofs": ["p"], **change})
    )
    assert isinstance(result, Valid)
    assert (result.tier == "user and provider") == bool(result.record.delegators)
    return [(d.id, d.basis) for d in result.record.delegators]


def facts(**change: Any) -> list[Any]:
    return counted(lambda proof, context: good(**change))


STANDING = [("u", ("standing",))]


def test_e3_a_standing_proof_counts() -> None:
    assert facts() == STANDING
    assert facts(valid_from=NOW + 60, valid_until=NOW + 0.5) == STANDING
    assert facts(named_agent_id=None, named_key=dict(AGENT.public_jwk)) == STANDING
    assert facts(issued_for_access=True) == STANDING  # it names the agent identifier
    assert facts(verified_under_key={"kty": "RSA", "n": "x", "e": "AQAB"}) == STANDING


@pytest.mark.parametrize(
    "change",
    [
        *({name: value} for name in ("verified_for_user", "covers_act") for value in (None, False, 1, "true")),
        *({"bearer": value} for value in (None, True, 0, "")),
        *({"issued_for_access": value} for value in (None, 0, 1, "", "false")),
        {"named_agent_id": None, "named_key": dict(AGENT.public_jwk), "issued_for_access": True},
        *({"user_id": value} for value in (None, 7, "", "\ud800")),
        *({"verified_under_key": value} for value in (None, "k", {}, {"kty": "OKP"}, dict(AGENT.public_jwk))),
        {"verified_under_key": {**AGENT.public_jwk, "alg": "other", "kid": "k"}},
        {"named_agent_id": None},
        {"named_agent_id": "aauth:other@operator.example"},
        {"named_agent_id": None, "named_key": USER_KEY},
        {"named_agent_id": None, "named_key": {}},
        *({"valid_until": value} for value in (None, NOW, "9", True, float("nan"), float("inf"), 10**400)),
        *({"valid_from": value} for value in (NOW + 60.5, "0", False, float("nan"), 10**400)),
        *({"kind": value} for value in (None, "other", ["standing"])),
    ],
    ids=repr,
)  # fmt: skip
def test_e3_one_missing_condition_is_enough(change: dict[str, Any]) -> None:
    check = verifier(proof_evaluators=[lambda proof, context: good(**change)])
    result = check.verify(support.act(proofs=["p"]))
    assert isinstance(result, Valid) and result.record.delegators == ()
    assert result.notes == ()  # the condition fails; the evaluator did not


def test_facts_that_raise_when_read_never_escape() -> None:
    class Hostile(dict[str, Any]):
        def get(self, *_: object) -> Any:
            raise RuntimeError

    check = verifier(proof_evaluators=[lambda p, c: good(verified_under_key=Hostile())])
    result = check.verify(support.act(proofs=["p"]))
    assert isinstance(result, Valid) and result.record.delegators == ()
    assert [n.code for n in result.notes] == ["proof-evaluator-failed"]


@pytest.mark.parametrize(
    "named",
    ["k", 7, {}, {"kty": "OKP"}, {**USER_KEY, "x": "!!"}, {**USER_KEY, "x": f"{USER_KEY['x']}"[:-1] + "B"}],
    ids=repr,
)
def test_e6_an_unreadable_named_key_names_no_key_and_does_no_harm_beside_the_agent(named: Any) -> None:
    assert facts(named_key=named) == STANDING
    assert facts(named_key=named, named_agent_id=None) == []


@pytest.mark.parametrize("alg", support.ALGS)
def test_e6_only_a_key_shown_to_differ_from_the_act_key_counts(alg: str) -> None:
    agent = support.signer(alg, "agent")
    own, other = dict(agent.public_jwk), dict(support.signer(alg, "user").public_jwk)
    parameter_set = "alg" if own["kty"] == "AKP" else "crv"
    member = "pub" if own["kty"] == "AKP" else "x"

    def under(key: Any) -> bool:
        return bool(
            counted(
                lambda proof, context: good(verified_under_key=key),
                signer=agent,
                agent_token=support.token(agent=agent),
            )
        )

    def without(name: str) -> dict[str, Any]:
        return {key: value for key, value in other.items() if key != name}

    assert under(other) and under({**without(member), parameter_set: "SYNTHETIC-other"})
    assert under({"kty": "SYNTHETIC-other"}) and under({**own, "kty": str(own["kty"]).lower()})
    assert not under(own) and not under(dict(reversed(own.items())))
    for name in ("kty", parameter_set, member):
        assert not under(without(name)) and not under({**other, name: 7})
    for wrong in ("", "QQ", "QR", f"{other[member]}=", f"{other[member]}AAAA"):
        assert not under({**other, member: wrong})


def test_e6_another_readable_named_key_does_no_harm_beside_the_agent() -> None:
    assert facts(named_key=USER_KEY) == STANDING
    assert facts(named_key=dict(AGENT.public_jwk)) == STANDING


def test_e6_the_act_key_with_unused_bits_set_is_not_another_key() -> None:
    x = str(AGENT.public_jwk["x"])
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    disguised = x[:-1] + alphabet[alphabet.index(x[-1]) + 1]
    assert facts(verified_under_key={**AGENT.public_jwk, "x": disguised}) == []


def test_an_es256_key_of_31_and_33_bytes_cannot_be_decoded() -> None:
    """The total is right and each length is wrong."""
    agent = support.signer("ES256", "agent")
    jwk = dict(support.signer("ES256", "user").public_jwk)
    raw = b"".join(b64url_decode(str(jwk[name])) for name in ("x", "y"))
    shifted = {**jwk, "x": b64url_encode(raw[:31]), "y": b64url_encode(raw[31:])}
    given: dict[str, Any] = {"signer": agent, "agent_token": support.token(agent=agent)}
    assert counted(lambda proof, context: good(verified_under_key=jwk), **given) == STANDING
    assert counted(lambda proof, context: good(verified_under_key=shifted), **given) == []
    assert reason(check_token(payload=support.token_payload(cnf={"jwk": shifted}))) == "step2.cnf-key"


def test_e3_approval() -> None:
    def approve(digest: str | None = None, **change: Any) -> list[Any]:
        return counted(
            lambda proof, context: good(
                **{
                    "kind": "approval",
                    "approved_act_digest": digest or context.act_digest,
                    "user_tied_to_act_by_local_state": True,
                    **change,
                }
            )
        )

    assert approve() == [("u", ("approval",))]
    assert approve("A" * 43) == approve(approved_act_digest=None) == []
    assert approve(user_tied_to_act_by_local_state=False) == []
    assert approve(user_tied_to_act_by_local_state=None) == []


def test_an_approval_attached_after_signing_counts_and_a_late_standing_proof_does_not() -> None:
    def evaluate(proof: str, context: ProofContext) -> Facts | None:
        if proof != "approval":
            return good()
        return good(
            user_id="approver",
            kind="approval",
            approved_act_digest=context.act_digest,
            user_tied_to_act_by_local_state=True,
        )

    signed = support.act(proofs=["standing"])
    data = attach_proofs(signed, ["approval", "late standing"])
    assert counted(evaluate, data=data) == [*STANDING, ("approver", ("approval",))]
    before, after = verifier().verify(signed), verifier().verify(data)
    assert isinstance(before, Valid) and isinstance(after, Valid)
    assert before.record == after.record


def test_e3_a_standing_proof_that_is_not_listed_does_not_count() -> None:
    members: dict[str, Any] = {"proofs": ["p"]}
    data = support.bundle(raw_jws(AGENT, ACT_HEADER, support.act_payload()), None, **members)
    assert counted(lambda proof, context: good(), data=data) == []


def test_e5_exactly_one_evaluator_must_answer() -> None:
    asked: list[int] = []

    def evaluator(number: int, answer: Any) -> Any:
        def evaluate(proof: str, context: ProofContext) -> Any:
            asked.append(number)
            if isinstance(answer, Exception):
                raise answer
            return answer

        return evaluate

    nothing, answers = evaluator(1, None), evaluator(2, good())
    fails, also = evaluator(3, OSError("down")), evaluator(4, good(verified_for_user=False))
    assert counted(nothing, answers, nothing) == STANDING
    assert counted(answers, also) == [] and counted(nothing) == []
    asked.clear()
    assert counted(fails, answers) == [] and counted(answers, fails) == []
    assert asked == [3, 2, 2, 3]


@pytest.mark.parametrize("answer", [ValueError("x"), True, "user", {"user_id": "u"}])
def test_a_failing_evaluator_does_not_fail_the_act(answer: object) -> None:
    def evaluate(proof: str, context: ProofContext) -> Any:
        if proof != "bad":
            return good()
        if isinstance(answer, Exception):
            raise answer
        return answer

    result = verifier(proof_evaluators=[evaluate]).verify(support.act(proofs=["bad", "good"]))
    assert isinstance(result, Valid) and result.tier == "user and provider"
    assert [(n.code, n.proof_index) for n in result.notes] == [("proof-evaluator-failed", 0)]


@pytest.mark.parametrize("before", [True, False])
def test_14_evaluators_and_the_commit(monkeypatch: pytest.MonkeyPatch, before: bool) -> None:
    """SP5 as built, and the own reading (OPEN, D3): only what an evaluator sees differs."""
    monkeypatch.setattr(_silent, "evaluators_run_before_commit", lambda: before)
    seen: list[str] = []

    def evaluate(proof: str, context: ProofContext) -> None:
        seen.append(proof)

    other_act = raw_jws(PROVIDER, ACT_HEADER, b"not JSON")
    check = verifier(proof_evaluators=[evaluate])
    data = support.with_raw_proofs(["p", support.token(), other_act])
    assert check.verify(data).valid and not check.verify(data).valid
    assert seen == (["p", "p"] if before else ["p"])


# --- async


def test_async_verifier_gives_the_same_results() -> None:
    inner = OneProcessMemoryStore(now=lambda: NOW)

    class Async:
        async def nonce_is_live(self, nonce: str) -> bool:
            await asyncio.sleep(0)
            return inner.nonce_is_live(nonce)

        async def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
            await asyncio.sleep(0)
            return inner.commit(replay_key=replay_key, keep_until=keep_until, nonce=nonce)

    async def evaluate(proof: str, context: ProofContext) -> Facts | None:
        if proof == "bad":
            raise ValueError
        return good()

    async def run() -> list[Result]:
        check = AsyncVerifier(
            recipient=Recipient(origin=ORIGIN),
            keys=pinned_keys(support.pins()),
            ascriptions=support.ascription_pins(),
            store=Async(),
            proof_evaluators=[evaluate],
            now=lambda: NOW,
        )
        data = support.act(proofs=["bad", "good"])
        return list(await asyncio.gather(*(check.verify(data) for _ in range(5))))

    results = asyncio.run(run())
    accepted = [r for r in results if isinstance(r, Valid)]
    assert len(accepted) == 1 and len(accepted[0].notes) == 1
    assert accepted[0].tier == "user and provider"
