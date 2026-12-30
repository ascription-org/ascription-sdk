"""Verification, steps 1 to 8 (S 4). One core that does no I/O, and two faces that drive it."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Generator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from . import _names, _silent
from ._algorithms import AVAILABLE, PublicKey, Refused, RefusedAlg, check_signature_form
from ._clock import Clock, read_clock, system_clock
from ._encoding import (
    Json,
    Malformed,
    NotAnObject,
    NotUtf8,
    b64url_decode,
    freeze_object,
    is_digest,
    read_object,
    sha256_b64url,
)
from ._identifiers import agent_identifier_fault, is_domain, is_never_fetched, provider_domain
from .config import (
    LEFT_OUT,
    AscriptionPin,
    PinnedAscriptions,
    PinnedKeys,
    Policy,
    Recipient,
)
from .errors import AscriptionError
from .proofs import (
    AsyncProofEvaluator,
    Facts,
    ProofContext,
    ProofEvaluator,
    is_never_a_proof,
    proof_counts,
)
from .store import AsyncStore, Store

type Tier = Literal["user and provider", "provider alone"]


@dataclass(frozen=True)
class Delegator:
    id: str
    basis: tuple[str, ...]


@dataclass(frozen=True)
class Record:
    """Step 8. `agent` names an agent only together with `provider`.

    `ascription` may be shown as the domain in whose name the agent speaks: named, not attributed,
    never as having signed, sent or approved the act and, where it differs from `provider`, only
    together with the provider (N1). `thread` and `in_reply_to` are the sender's claims. Do not present an
    act as an answer, or as part of a conversation, without your own record of the act named (N20).
    """

    act_digest: str
    agent: str
    provider: str
    ascription: str
    type: str
    delegators: tuple[Delegator, ...]
    thread: str | None
    """None if the act has no such claim; `to_dict` then has no such member. So for `in_reply_to`."""
    in_reply_to: str | None
    verified_at: int

    def to_dict(self) -> dict[str, object]:
        conversation = {"thread": self.thread, "in_reply_to": self.in_reply_to}
        return {
            "act_digest": self.act_digest,
            "agent": self.agent,
            "provider": self.provider,
            "ascription": self.ascription,
            "type": self.type,
            "delegators": [{"id": d.id, "basis": list(d.basis)} for d in self.delegators],
            **{name: value for name, value in conversation.items() if value is not None},
            "verified_at": self.verified_at,
        }


@dataclass(frozen=True)
class Note:
    """Something the caller should know that is not part of the record."""

    code: str
    proof_index: int


@dataclass(frozen=True)
class Valid:
    """Keep the bundle bytes, `provider_key`, `ascription_pin` and the record if you may need the
    attribution later (N15)."""

    record: Record
    tier: Tier
    payload: Mapping[str, Json]
    payload_bytes: bytes = field(repr=False)
    provider_key: Mapping[str, Json] = field(repr=False)
    ascription_pin: AscriptionPin
    """The pin that stood for the file of the ascription domain (N19)."""
    notes: tuple[Note, ...] = ()
    valid: Literal[True] = True


@dataclass(frozen=True)
class Invalid:
    """No record, no payload and no name from the bundle (N1). `reason` is diagnostic only."""

    step: int
    reason: str
    valid: Literal[False] = False


type Result = Valid | Invalid


class _Fail(Exception):
    def __init__(self, step: int, reason: str) -> None:
        super().__init__(reason)
        self.result = Invalid(step, reason)


@dataclass(frozen=True)
class _Call:
    """A request from the core to its driver: call this, and send back the answer."""

    function: Callable[..., object]
    arguments: tuple[object, ...] = ()
    named: Mapping[str, object] = field(default_factory=dict)

    def __call__(self) -> object:
        return self.function(*self.arguments, **self.named)


_NO_POLICY = Policy()

type _Counts = tuple[tuple[Delegator, ...], tuple[Note, ...]]
type _Core = Generator[_Call, object, Result]


@dataclass(frozen=True)
class _Jws:
    header: dict[str, Json]
    payload: dict[str, Json]
    payload_bytes: bytes
    signature: bytes
    signing_input: bytes


@dataclass(frozen=True)
class _Bundle:
    """What step 1 gives."""

    act_text: str
    token_text: str
    act: _Jws
    token: _Jws
    ascription: str
    type: str
    thread: str | None
    in_reply_to: str | None
    proofs: list[str]
    listed: list[str]


@dataclass(frozen=True)
class _Token:
    """What the token says, before its signature is verified."""

    iss: str
    provider: str
    agent_jwk: Mapping[str, Json]
    agent_key: PublicKey


def _parse_jws(text: str) -> _Jws:
    segments = text.split(".")
    if len(segments) != 3:
        raise Malformed("not a compact JWS")
    header, payload, signature = (b64url_decode(segment) for segment in segments)
    return _Jws(
        read_object(header),
        read_object(payload),
        payload,
        signature,
        f"{segments[0]}.{segments[1]}".encode("ascii"),
    )


def _seconds(value: Json) -> float | None:
    if isinstance(value, int | float) and not isinstance(value, bool):
        return _silent.as_time(value)
    return None


def _check_times(
    step: int, claims: Mapping[str, Json], now: int, skew: float, longest: float, nbf: bool
) -> float:
    """The time checks that an act and a token share. Returns `exp`."""
    iat, exp = _seconds(claims.get("iat")), _seconds(claims.get("exp"))
    if iat is None or exp is None:
        raise _Fail(step, f"step{step}.times")
    latest_start = _silent.latest_start(now, skew)
    if not iat <= latest_start:
        raise _Fail(step, f"step{step}.iat")
    if not now < exp:
        raise _Fail(step, f"step{step}.exp")
    if not iat < exp:
        raise _Fail(step, f"step{step}.exp-not-after-iat")
    if not _silent.lifetime(iat, exp) <= longest:
        raise _Fail(step, f"step{step}.lifetime")
    if nbf and "nbf" in claims:
        start = _seconds(claims["nbf"])
        if start is None or not start <= latest_start:
            raise _Fail(step, f"step{step}.nbf")
    return exp


def _audiences(aud: Json) -> list[str] | None:
    """A.3: the token's `aud`, a string or an array of strings. None if it is neither."""
    return [aud] if isinstance(aud, str) else _string_list(aud)


def _accepted(alg: Json, policy: frozenset[str] | None) -> bool:
    return isinstance(alg, str) and alg in AVAILABLE and (policy is None or alg in policy)


class _Verification:
    def __init__(
        self,
        recipient: Recipient,
        keys: PinnedKeys,
        ascriptions: PinnedAscriptions,
        store: object,
        policy: Policy,
        proof_evaluators: Sequence[Callable[..., object]] | None,
        now: Clock | None,
    ) -> None:
        proof_evaluators = () if proof_evaluators is None else proof_evaluators
        if not isinstance(recipient, Recipient):
            raise AscriptionError("config.recipient", "recipient must be a Recipient")
        if not isinstance(keys, PinnedKeys):
            raise AscriptionError("config.keys", "keys must come from pinned_keys")
        if not isinstance(ascriptions, PinnedAscriptions):
            raise AscriptionError(
                "config.ascriptions", "ascriptions must come from pinned_ascriptions"
            )
        if not isinstance(policy, Policy):
            raise AscriptionError("config.policy", "leave policy out or give a Policy")
        commit = getattr(store, "commit", None)
        nonce_is_live = getattr(store, "nonce_is_live", None)
        if not callable(commit) or not callable(nonce_is_live):
            raise AscriptionError("config.store", "a store with commit and nonce_is_live is needed")
        if not isinstance(proof_evaluators, Sequence) or not all(map(callable, proof_evaluators)):
            raise AscriptionError("config.evaluators", "proof_evaluators must be a list of callables")
        if now is not None and not callable(now):
            raise AscriptionError("config.options", "now must be a function")
        self._commit: Callable[..., object] = commit
        self._nonce_is_live: Callable[..., object] = nonce_is_live
        self._own = recipient.own_identifiers
        self._replay_identifier = recipient.replay_identifier
        self._keys = keys
        self._ascriptions = ascriptions
        self._policy = policy
        self._act_algs = _frozen(policy.act_algs)
        self._token_algs = _frozen(policy.token_algs)
        self._evaluators = tuple(proof_evaluators)
        self._now = system_clock if now is None else now

    def start(self, bundle: bytes | bytearray | memoryview) -> _Core:
        if not isinstance(bundle, bytes | bytearray | memoryview):
            raise AscriptionError("input.bundle", "give the bundle's bytes as they were received")
        return self._guard(bytes(bundle))

    def _guard(self, bundle: bytes) -> _Core:
        try:
            return (yield from self._run(bundle))
        except _Fail as fail:
            return fail.result

    def _run(self, bundle: bytes) -> _Core:
        policy = self._policy
        now = read_clock(self._now)
        if now is None:
            raise _Fail(1, _silent.UNAVAILABLE + "clock")

        # The checks run in the order of rule V9: first all that need no key, then what stands for the
        # ascription domain's file, the provider's key and both signatures, and only then the store.

        # Step 1. Parse.
        parsed = self._parse(bundle)
        act_jws, token_jws, listed = parsed.act, parsed.token, parsed.listed

        # Step 2. Identity check, without the provider's key.
        token = self._check_token(parsed, now)
        agent_key, provider = token.agent_key, token.provider

        # Step 3. Bind.
        claims = act_jws.payload
        sub = token_jws.payload.get("sub")
        agent = claims.get("iss")
        if not isinstance(sub, str) or not isinstance(agent, str) or agent != sub:
            raise _Fail(3, "step3.iss-sub")
        fault = agent_identifier_fault(sub, provider)
        if fault is not None:
            raise _Fail(3, f"step3.{fault}")

        # Step 4. Act signature: its alg and its form.
        if act_jws.header.get("alg") != agent_key.alg:
            raise _Fail(4, "step4.alg")
        _check_form(4, "signature", agent_key.alg, act_jws)

        # Step 5. Audience and freshness.
        audience = claims.get("aud")
        if not isinstance(audience, str):
            raise _Fail(5, "step5.aud-type")
        if audience not in self._own:
            raise _Fail(5, "step5.aud")
        exp = _check_times(
            5,
            claims,
            now,
            policy.skew_seconds,
            policy.max_act_lifetime_seconds,
            _silent.act_nbf_is_checked(),
        )
        jti = claims.get("jti")
        if not isinstance(jti, str) or not 1 <= len(jti.encode("utf-8")) <= 128:
            raise _Fail(5, "step5.jti")
        nonce: str | None = None
        if policy.require_nonce:
            if _names.NONCE_CLAIM not in claims:
                raise _Fail(5, "step5.nonce-missing")
            claimed = claims[_names.NONCE_CLAIM]
            if not isinstance(claimed, str):
                raise _Fail(5, "step5.nonce-type")
            nonce = claimed

        # Step 6. Listed proofs present.
        proofs = parsed.proofs
        digests = [sha256_b64url(proof.encode("utf-8")) for proof in proofs]
        if not set(listed) <= set(digests):
            raise _Fail(6, "step6.listed-proof-missing")

        # Steps 2 and 4 again. The ascription pin, the provider's key, then the two signatures.
        ascription_pin = self._check_ascription(parsed, provider)
        provider_key = self._check_token_signature(token_jws, token.iss)
        _check_signature(4, "signature", agent_key, act_jws)

        # Step 5 again. Only a signed act makes this relying party ask its store.
        if nonce is not None:
            live = yield from self._ask_store(_Call(self._nonce_is_live, (nonce,)), (True, False))
            if not live:
                raise _Fail(5, "step5.nonce")

        act_digest = sha256_b64url(act_jws.signing_input)
        payload = freeze_object(claims)

        def count() -> Generator[_Call, object, _Counts]:
            context = ProofContext(
                agent=agent,
                provider=provider,
                type=parsed.type,
                ascription=parsed.ascription,
                act_key=token.agent_jwk,
                act_digest=act_digest,
                act_payload=payload,
                now=now,
            )
            never = (parsed.act_text, parsed.token_text)
            offered = [
                (index, proof, digest in listed)
                for index, (proof, digest) in enumerate(zip(proofs, digests, strict=True))
                if proof not in never and not is_never_a_proof(proof)
            ]
            return (yield from self._count(offered, context))

        counts: _Counts | None = None
        if _silent.evaluators_run_before_commit():
            counts = yield from count()

        # Step 7. Commit.
        request = _Call(
            self._commit,
            named={
                "replay_key": (self._replay_identifier, provider, parsed.type, agent, jti),
                "keep_until": _silent.keep_until(exp, policy.skew_seconds),
                "nonce": nonce,
            },
        )
        if (yield from self._ask_store(request, ("committed", "present"))) != "committed":
            raise _Fail(7, "step7.replay-or-nonce")

        # Step 8. Record.
        if counts is None:
            counts = yield from count()
        delegators, notes = counts
        return Valid(
            record=Record(
                act_digest=act_digest,
                agent=agent,
                provider=provider,
                ascription=parsed.ascription,
                type=parsed.type,
                delegators=delegators,
                thread=parsed.thread,
                in_reply_to=parsed.in_reply_to,
                verified_at=now,
            ),
            tier="user and provider" if delegators else "provider alone",
            payload=payload,
            payload_bytes=act_jws.payload_bytes,
            provider_key=provider_key,
            ascription_pin=ascription_pin,
            notes=notes,
        )

    def _parse(self, data: bytes) -> _Bundle:
        if len(data) > self._policy.max_bundle_bytes:
            raise _Fail(1, "step1.bundle-size")
        try:
            bundle = read_object(data)
        except NotUtf8:
            raise _Fail(1, "step1.bundle-utf8") from None
        except NotAnObject:
            raise _Fail(1, "step1.bundle-not-object") from None
        except Malformed:
            raise _Fail(1, "step1.bundle-json") from None
        act_text = bundle.get(_names.ACT_MEMBER)
        token_text = bundle.get(_names.TOKEN_MEMBER)
        if not isinstance(act_text, str):
            raise _Fail(1, "step1.act-member")
        if not isinstance(token_text, str):
            raise _Fail(1, "step1.token-member")
        proofs = _string_list(bundle.get(_names.PROOFS_MEMBER, []))
        if proofs is None:
            raise _Fail(1, "step1.proofs-member")
        if len(proofs) > self._policy.max_proofs:
            raise _Fail(1, "step1.proofs-count")
        try:
            act = _parse_jws(act_text)
        except Malformed:
            raise _Fail(1, "step1.act-jws") from None
        try:
            token = _parse_jws(token_text)
        except Malformed:
            raise _Fail(1, "step1.token-jws") from None
        header = act.header
        if (
            header.get("typ") != _names.ACT_TYP
            or not _names.REFUSED_HEADER.isdisjoint(header)
            or not _names.FORBIDDEN_ACT_HEADER.isdisjoint(header)
            or not _accepted(header.get("alg"), self._act_algs)
        ):
            raise _Fail(1, "step1.act-header")
        if not _names.REFUSED_HEADER.isdisjoint(token.header):
            raise _Fail(1, "step1.token-header")
        ascription, type_name = _ascription_claim(act.payload)
        thread = _conversation_claim(act.payload, _names.THREAD_CLAIM)
        in_reply_to = _conversation_claim(act.payload, _names.REPLY_CLAIM)
        listed = _string_list(act.payload.get(_names.PROOFS_CLAIM, []))
        if listed is None or not all(is_digest(digest) for digest in listed):
            raise _Fail(1, "step1.proofs-claim")
        return _Bundle(
            act_text=act_text,
            token_text=token_text,
            act=act,
            token=token,
            ascription=ascription,
            type=type_name,
            thread=thread,
            in_reply_to=in_reply_to,
            proofs=proofs,
            listed=listed,
        )

    def _check_token(self, parsed: _Bundle, now: int) -> _Token:
        token = parsed.token
        header, claims, policy = token.header, token.payload, self._policy
        alg, kid = header.get("alg"), header.get("kid")
        if (
            header.get("typ") != _names.TOKEN_TYP
            or not isinstance(alg, str)
            or not _accepted(alg, self._token_algs)
            or not isinstance(kid, str)
        ):
            raise _Fail(2, "step2.token-header")
        if claims.get("dwk") != _names.TOKEN_DWK:
            raise _Fail(2, "step2.dwk")
        iss = claims.get("iss")
        provider = provider_domain(iss)
        if not isinstance(iss, str) or provider is None:
            raise _Fail(2, "step2.iss")
        cnf = claims.get("cnf")
        jwk = cnf.get("jwk") if isinstance(cnf, Mapping) else None
        if not isinstance(jwk, Mapping):
            raise _Fail(2, "step2.cnf")
        if not _names.PRIVATE_JWK_MEMBERS.isdisjoint(jwk):
            raise _Fail(2, "step2.cnf-private")
        agent_key = _public_key("step2.cnf-key", jwk, "step2.cnf-alg")
        _check_form(2, "token-signature", alg, token)
        _check_times(
            2,
            claims,
            now,
            policy.skew_seconds,
            policy.max_token_lifetime_seconds,
            _silent.token_nbf_is_checked(),
        )
        if "aud" in claims:
            audiences = _audiences(claims["aud"])
            if audiences is None:
                raise _Fail(2, "step2.aud-type")
            if self._own.isdisjoint(audiences):
                raise _Fail(2, "step2.aud")
        if _names.MARK_CLAIM not in claims:
            raise _Fail(2, "step2.mark-missing")
        mark = claims[_names.MARK_CLAIM]
        if not isinstance(mark, str) or mark != parsed.ascription:
            raise _Fail(2, "step2.mark")
        self._check_names(parsed, iss, provider)
        return _Token(iss, provider, freeze_object(jwk), agent_key)

    def _check_names(self, parsed: _Bundle, iss: str, provider: str) -> None:
        """Policy, the names that are never fetched (N19) and an empty list of pinned keys (S 4)."""
        accept = self._policy.accept
        if accept is not LEFT_OUT:
            names = {
                _names.ASCRIPTION_CLAIM: parsed.ascription,
                _names.PROVIDER: provider,
                _names.TYPE: parsed.type,
            }
            assert isinstance(accept, tuple)
            if not any(all(names[name] == entry[name] for name in entry) for entry in accept):
                raise _Fail(2, "step2.policy")
        if is_never_fetched(parsed.ascription) and parsed.ascription not in self._ascriptions.by_domain:
            raise _Fail(2, "step2.never-fetched-ascription")
        pinned = self._keys.by_issuer.get(iss)
        if pinned is None and is_never_fetched(provider):
            raise _Fail(2, "step2.never-fetched-provider")
        if pinned is not None and not pinned:
            raise _Fail(2, "step2.pinned-no-keys")

    def _check_ascription(self, parsed: _Bundle, provider: str) -> AscriptionPin:
        """N19. Only a pin can stand for the ascription domain's file: nothing is fetched (W1)."""
        if parsed.ascription not in self._ascriptions.by_domain:
            raise _Fail(2, "step2.ascription-file")
        pin = self._ascriptions.select(parsed.ascription, provider, parsed.type)
        if pin is None:
            raise _Fail(2, "step2.ascription-no-entry")
        return pin

    def _check_token_signature(self, token: _Jws, iss: str) -> Mapping[str, Json]:
        """The pinned key that the token names, once the token has verified under it."""
        kid, alg = token.header.get("kid"), token.header.get("alg")
        assert isinstance(kid, str) and isinstance(alg, str)
        selected = self._keys.select(iss, kid, alg)
        if selected is None:
            raise _Fail(2, "step2.token-invalid")
        if not _names.PRIVATE_JWK_MEMBERS.isdisjoint(selected):
            raise _Fail(2, "step2.token-key-private")
        token_key = _public_key("step2.token-key", selected, "step2.token-key")
        _check_signature(2, "token-signature", token_key, token)
        return selected

    def _ask_store(
        self, request: _Call, answers: tuple[object, ...]
    ) -> Generator[_Call, object, object]:
        """A store that fails, or answers something else, is step 7 (rule R5), nonce read included."""
        try:
            answer = yield request
        except Exception:
            raise _Fail(7, _silent.UNAVAILABLE + "store") from None
        if not any(answer is known or (isinstance(answer, str) and answer == known) for known in answers):
            raise _Fail(7, _silent.UNAVAILABLE + "store")
        return answer

    def _count(
        self, offered: Sequence[tuple[int, str, bool]], context: ProofContext
    ) -> Generator[_Call, object, _Counts]:
        latest_start = _silent.latest_start(context.now, self._policy.skew_seconds)
        users: list[tuple[str, set[str]]] = []
        notes: list[Note] = []
        for index, proof, listed in offered:
            facts, failed = yield from self._ask_evaluators(proof, context)
            counts = False
            if facts is not None:
                try:
                    counts = proof_counts(facts, context, listed, latest_start)
                except Exception:  # facts that raise when they are read (rule V7)
                    failed = True
            if failed:
                notes.append(Note("proof-evaluator-failed", index))
            if facts is None or not counts:
                continue
            assert facts.user_id is not None and facts.kind is not None
            for user, basis in users:
                if _silent.same_user(user, facts.user_id):
                    basis.add(facts.kind)
                    break
            else:
                users.append((facts.user_id, {facts.kind}))
        delegators = tuple(
            Delegator(user, tuple(b for b in ("standing", "approval") if b in basis))
            for user, basis in users
        )
        return delegators, tuple(notes)

    def _ask_evaluators(
        self, proof: str, context: ProofContext
    ) -> Generator[_Call, object, tuple[Facts | None, bool]]:
        """E5: every evaluator is asked. The facts, if exactly one gave any; and whether one failed."""
        answers: list[Facts] = []
        failed = False
        for evaluator in self._evaluators:
            try:
                answer = yield _Call(evaluator, (proof, context))
            except Exception:
                failed = True
                continue
            if isinstance(answer, Facts):
                answers.append(answer)
            elif answer is not None:
                failed = True
        return (answers[0] if len(answers) == 1 and not failed else None), failed


def _frozen(value: object) -> frozenset[str] | None:
    if value is LEFT_OUT:
        return None
    assert isinstance(value, frozenset)
    return value


def _ascription_claim(claims: Mapping[str, Json]) -> tuple[str, str]:
    """N17: the ascription domain and the identity type."""
    claim = claims.get(_names.ASCRIPTION_CLAIM)
    if not isinstance(claim, Mapping) or claim.keys() != {_names.DOMAIN, _names.TYPE}:
        raise _Fail(1, "step1.ascription-claim")
    domain, type_name = claim[_names.DOMAIN], claim[_names.TYPE]
    if not isinstance(domain, str) or not isinstance(type_name, str):
        raise _Fail(1, "step1.ascription-claim")
    if not is_domain(domain):
        raise _Fail(1, "step1.ascription-domain")
    if type_name != _names.TYPE_AAUTH:
        raise _Fail(1, "step1.ascription-type")
    return domain, type_name


def _conversation_claim(claims: Mapping[str, Json], name: str) -> str | None:
    if name not in claims:
        return None
    value = claims[name]
    if not isinstance(value, str) or not is_digest(value):
        raise _Fail(1, "step1.conversation-claim")
    return value


def _string_list(value: Json) -> list[str] | None:
    if not isinstance(value, list):
        return None
    strings = [item for item in value if isinstance(item, str)]
    return strings if len(strings) == len(value) else None


def _public_key(reason: str, jwk: Mapping[str, Json], alg_reason: str) -> PublicKey:
    try:
        return PublicKey.from_jwk(jwk)
    except RefusedAlg:
        raise _Fail(2, alg_reason) from None
    except Refused:
        raise _Fail(2, reason) from None


def _check_form(step: int, what: str, alg: str, jws: _Jws) -> None:
    try:
        check_signature_form(alg, jws.signature)
    except Refused:
        raise _Fail(step, f"step{step}.{what}-form") from None


def _check_signature(step: int, what: str, key: PublicKey, jws: _Jws) -> None:
    try:
        key.verify(jws.signature, jws.signing_input)
    except Refused:
        raise _Fail(step, f"step{step}.{what}") from None


class Verifier:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Checks bundles for one relying party. It opens no connection and never raises for a bad
    bundle. Configuration is checked here, when it is built.

    An act passes only if two pins are held: a key of its provider (`keys`) and the provider of its
    ascription domain (`ascriptions`). Neither follows from the other."""

    def __init__(
        self,
        *,
        recipient: Recipient,
        keys: PinnedKeys,
        ascriptions: PinnedAscriptions,
        store: Store,
        policy: Policy = _NO_POLICY,
        proof_evaluators: Sequence[ProofEvaluator] | None = None,
        now: Clock | None = None,
    ) -> None:
        self._core = _Verification(
            recipient, keys, ascriptions, store, policy, proof_evaluators, now
        )

    def verify(self, bundle: bytes | bytearray | memoryview) -> Result:
        core = self._core.start(bundle)
        try:
            call = next(core)
            while True:
                try:
                    answer = call()
                    if inspect.isawaitable(answer):
                        if inspect.iscoroutine(answer):
                            answer.close()
                        raise TypeError("an async store or evaluator needs AsyncVerifier")
                except Exception as error:
                    call = core.throw(error)
                else:
                    call = core.send(answer)
        except StopIteration as done:
            result: Result = done.value
            return result


class AsyncVerifier:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    `Verifier`, for a store and evaluators that are async."""

    def __init__(
        self,
        *,
        recipient: Recipient,
        keys: PinnedKeys,
        ascriptions: PinnedAscriptions,
        store: AsyncStore,
        policy: Policy = _NO_POLICY,
        proof_evaluators: Sequence[AsyncProofEvaluator] | None = None,
        now: Clock | None = None,
    ) -> None:
        self._core = _Verification(
            recipient, keys, ascriptions, store, policy, proof_evaluators, now
        )

    async def verify(self, bundle: bytes | bytearray | memoryview) -> Result:
        core = self._core.start(bundle)
        try:
            call = next(core)
            while True:
                try:
                    answer = call()
                    if inspect.isawaitable(answer):
                        answer = await answer
                except Exception as error:
                    call = core.throw(error)
                else:
                    call = core.send(answer)
        except StopIteration as done:
            result: Result = done.value
            return result
