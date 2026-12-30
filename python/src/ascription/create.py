"""The agent side: create a signed act and its bundle."""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from typing import NamedTuple

from . import _names, _silent
from ._algorithms import ROWS, PublicKey, Refused, check_signature_form
from ._clock import MAX, Clock, read_clock, system_clock
from ._encoding import (
    Json,
    Malformed,
    b64url_encode,
    check_json,
    is_digest,
    read_object,
    sha256_b64url,
    write_json,
)
from ._identifiers import agent_identifier_fault, is_domain, provider_domain
from .errors import AscriptionError
from .proofs import is_never_a_proof
from .signer import Signer, checked_public_key, sign_compact, signer_key
from .verify import _audiences, _parse_jws, _seconds

MAX_ACT_LIFETIME_SECONDS = 300


class CreatedAct(NamedTuple):
    bundle: bytes
    act_digest: str


def create_act(
    *,
    signer: Signer,
    agent_token: str,
    aud: str,
    claims: Mapping[str, Json] | None = None,
    proofs: Sequence[str] | None = None,
    nonce: str | None = None,
    lifetime_seconds: int | None = None,
    recipient_max_act_lifetime_seconds: int | None = None,
    thread: str | None = None,
    in_reply_to: str | None = None,
    now: Clock | None = None,
) -> CreatedAct:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Sign one act and put it in a bundle with the agent token and the proofs.

    `aud` is the `iss` of the recipient's last verified act to this agent; else the origin being
    contacted; else the identifier this agent was given; for a group, the group's identifier.

    The act names the ascription domain that the token's mark holds, and the token's identity type.
    Neither can be set here: another domain needs another agent, which its provider marks for it.

    The act is valid for 120 seconds unless `lifetime_seconds` says otherwise, 300 at most. A recipient
    with the default policy refuses every act of more than 300 seconds. For one whose policy is known
    to allow another lifetime, give it as `recipient_max_act_lifetime_seconds`: it then is the limit in
    place of 300. A long life has a cost: until `exp`, whoever holds the bundle can present the act,
    and whoever joins a group late can accept it (S 6).

    `in_reply_to` is the digest of the act that this one answers. `thread` is that act's own thread, or
    its digest if it has none; the first act of a conversation carries no `thread` (A.4). Both are
    this sender's claims. The recipient compares them with its own records, and nothing here does.

    Every proof given here is a standing proof, listed in the signed act. An approval names the
    act's digest, so it exists only later: show `act_digest` to the user, then `attach_proofs`.

    `now` gives the time in whole seconds; the default is the system's clock. It weakens no check: a
    sender whose clock is wrong makes acts that recipients refuse.
    """
    return _create(
        signer=signer,
        agent_token=agent_token,
        aud=aud,
        claims={} if claims is None else claims,
        proofs=() if proofs is None else proofs,
        nonce=nonce,
        lifetime_seconds=120 if lifetime_seconds is None else lifetime_seconds,
        recipient_max_act_lifetime_seconds=recipient_max_act_lifetime_seconds,
        thread=thread,
        in_reply_to=in_reply_to,
        now=system_clock if now is None else now,
        jti=b64url_encode(secrets.token_bytes(16)),
    )


def attach_proofs(bundle: bytes, proofs: Sequence[str]) -> bytes:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Add proofs, normally approvals, to a bundle whose act is already signed (rule C7).

    The act and the token keep their exact bytes, so the signature and the act's digest hold. This
    signs nothing and verifies nothing. A proof already in the bundle is not added twice.
    """
    if not isinstance(bundle, bytes | bytearray | memoryview):
        raise AscriptionError("input.bundle", "give the bundle's bytes")
    try:
        members = read_object(bytes(bundle))
    except Malformed as fault:
        raise AscriptionError("input.bundle", f"the bundle is refused: {fault}") from None
    act, token = members.get(_names.ACT_MEMBER), members.get(_names.TOKEN_MEMBER)
    present = members.get(_names.PROOFS_MEMBER, [])
    if not isinstance(act, str) or not isinstance(token, str) or not isinstance(present, list):
        raise AscriptionError("input.bundle", "the act, the token or the proofs are not well formed")
    if not members.keys() <= {_names.ACT_MEMBER, _names.TOKEN_MEMBER, _names.PROOFS_MEMBER}:
        raise AscriptionError("input.bundle", "a member this package cannot write back unchanged")
    if not all(isinstance(proof, str) for proof in present):
        raise AscriptionError("input.bundle", "a proof in the bundle is not a string")
    if isinstance(proofs, str | bytes) or not isinstance(proofs, Sequence):
        raise AscriptionError("input.proofs", "proofs must be a list of strings")
    result = list(present)
    for proof in proofs:
        _check_text(proof, "input.proofs")
        if proof in (act, token) or is_never_a_proof(proof):
            raise AscriptionError("input.proofs", "an act or agent token is never a proof (N11)")
        if proof not in result:
            result.append(proof)
    if len(result) > _silent.MAX_PROOFS:
        raise AscriptionError("input.proofs", f"more than {_silent.MAX_PROOFS} proofs")
    return _write_bundle(act, token, result)


def _write_bundle(act: str, token: str, proofs: Sequence[Json]) -> bytes:
    members: dict[str, Json] = {_names.ACT_MEMBER: act, _names.TOKEN_MEMBER: token}
    if proofs:
        members[_names.PROOFS_MEMBER] = list(proofs)
    bundle = write_json(members)
    if len(bundle) > _silent.MAX_BUNDLE_BYTES:
        raise AscriptionError(
            "input.too-large", f"the bundle is over {_silent.MAX_BUNDLE_BYTES} bytes"
        )
    return bundle


def _create(
    *,
    signer: Signer,
    agent_token: str,
    aud: str,
    claims: Mapping[str, Json],
    proofs: Sequence[str],
    nonce: str | None,
    lifetime_seconds: int,
    recipient_max_act_lifetime_seconds: int | None = None,
    thread: str | None = None,
    in_reply_to: str | None = None,
    now: Clock,
    jti: str,
) -> CreatedAct:
    """`create_act` with the random identifier given. For tests only: a repeated `jti` is a replay."""
    key = signer_key(signer)
    seconds = clock_reading(now)
    agent, mark = _agent_of(agent_token, key, seconds)
    if not isinstance(claims, Mapping):
        raise AscriptionError("input.claims", "claims must be a mapping")
    if _names.MARK_CLAIM in claims:
        raise AscriptionError(
            "input.reserved-claim",
            f"`{_names.MARK_CLAIM}` is the mark: it belongs in the provider's token, not in an act",
        )
    if not _names.ACT_CLAIMS.isdisjoint(claims):
        raise AscriptionError(
            "input.reserved-claim", "a name of the act's own claims; put your data inside your own object"
        )
    _check_data(claims, "input.claims")
    _check_text(aud, "input.aud")
    if nonce is not None:
        _check_text(nonce, "input.nonce")
    if isinstance(proofs, str | bytes) or not isinstance(proofs, Sequence):
        raise AscriptionError("input.proofs", "proofs must be a list of strings")
    if len(proofs) > _silent.MAX_PROOFS:
        raise AscriptionError("input.proofs", f"more than {_silent.MAX_PROOFS} proofs")
    for proof in proofs:
        _check_text(proof, "input.proofs")
        if is_never_a_proof(proof):
            raise AscriptionError("input.proofs", "an act or agent token is never a proof (N11)")
    longest = MAX_ACT_LIFETIME_SECONDS
    if recipient_max_act_lifetime_seconds is not None:
        longest = recipient_max_act_lifetime_seconds
        _check_lifetime(longest, MAX, "input.lifetime")
    _check_lifetime(lifetime_seconds, longest, "input.lifetime")
    if seconds + lifetime_seconds > MAX:
        raise AscriptionError("input.lifetime", "exp would be a number not every language can hold")
    for digest, code in ((thread, "input.thread"), (in_reply_to, "input.in-reply-to")):
        if digest is not None and not (isinstance(digest, str) and is_digest(digest)):
            raise AscriptionError(code, "expected an act's digest: 43 base64url characters")

    payload: dict[str, Json] = {
        "iss": agent,
        "aud": aud,
        _names.ASCRIPTION_CLAIM: {_names.DOMAIN: mark, _names.TYPE: _names.TYPE_AAUTH},
        "iat": seconds,
        "exp": seconds + lifetime_seconds,
        "jti": jti,
    }
    if nonce is not None:
        payload[_names.NONCE_CLAIM] = nonce
    if proofs:
        payload[_names.PROOFS_CLAIM] = [sha256_b64url(p.encode("utf-8")) for p in proofs]
    payload.update(claims)
    if thread is not None:
        payload[_names.THREAD_CLAIM] = thread
    if in_reply_to is not None:
        payload[_names.REPLY_CLAIM] = in_reply_to
    header = write_json({"alg": key.alg, "typ": _names.ACT_TYP})
    content = write_json(payload)
    # Every refusal comes before signing, the size too: a signature's length is known.
    parts = (header, content, bytes(ROWS[key.alg].signature_size))
    _write_bundle(".".join(b64url_encode(part) for part in parts), agent_token, proofs)
    signing_input, act = sign_compact(signer, key, header, content)
    bundle = _write_bundle(act, agent_token, proofs)
    return CreatedAct(bundle, sha256_b64url(signing_input.encode("ascii")))


def _agent_of(agent_token: str, key: PublicKey, now: int) -> tuple[str, str]:
    """The token's `sub` and mark. Rule C11: refuse what every recipient refuses, whatever its clock, policy
    and keys. The token's signature needs the provider's key, so it is the recipient's to verify."""
    if not isinstance(agent_token, str):
        raise AscriptionError("token.malformed", "the agent token must be a string")
    try:
        token = _parse_jws(agent_token)
    except Malformed:
        raise AscriptionError("token.malformed", "the agent token is not a well-formed JWS") from None
    header, claims = token.header, token.payload
    alg, iss, sub = header.get("alg"), claims.get("iss"), claims.get("sub")
    domain, mark = provider_domain(iss), claims.get(_names.MARK_CLAIM)
    if (
        header.get("typ") != _names.TOKEN_TYP
        or not isinstance(alg, str)
        or alg not in ROWS
        or not isinstance(header.get("kid"), str)
        or not _names.REFUSED_HEADER.isdisjoint(header)
        or claims.get("dwk") != _names.TOKEN_DWK
        or domain is None
        or not is_domain(mark)
        or not isinstance(sub, str)
        or agent_identifier_fault(sub, domain) is not None
    ):
        raise AscriptionError("token.malformed", "not an agent token of this specification")
    cnf = claims.get("cnf")
    agent_key = checked_public_key(
        cnf.get("jwk") if isinstance(cnf, Mapping) else None, "token.malformed"
    )
    iat, exp = _seconds(claims.get("iat")), _seconds(claims.get("exp"))
    if iat is None or exp is None or not iat < exp:
        raise AscriptionError("token.malformed", "the token's iat and exp are no period of time")
    if "nbf" in claims and _seconds(claims["nbf"]) is None:
        raise AscriptionError("token.malformed", "the token's nbf is not a number")
    if "aud" in claims and _audiences(claims["aud"]) is None:
        raise AscriptionError("token.malformed", "the token's aud is no string or list of strings")
    try:
        check_signature_form(alg, token.signature)
    except Refused:
        raise AscriptionError("token.malformed", "the token's signature has a wrong form") from None
    if not now < exp:
        raise AscriptionError("token.expired", "the agent token has expired")
    if agent_key != key:
        raise AscriptionError("signer.not-token-key", "the signer's key is not the token's cnf.jwk")
    return sub, mark


def clock_reading(now: object) -> int:
    if not callable(now):
        raise AscriptionError("input.options", "now must be a function")
    seconds = read_clock(now)
    if seconds is None:
        raise AscriptionError("input.clock", "the clock failed, or did not give whole seconds")
    return seconds


def _check_data(value: object, code: str) -> None:
    try:
        check_json(value)
    except Malformed as fault:
        raise AscriptionError(code, f"not JSON data that can be read back: {fault}") from None


def _check_text(value: object, code: str) -> None:
    if not isinstance(value, str):
        raise AscriptionError(code, "expected a string")
    _check_data(value, code)


def _check_lifetime(value: object, longest: int, code: str) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= longest:
        raise AscriptionError(code, f"a whole number of seconds from 1 to {longest}")
