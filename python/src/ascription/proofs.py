"""Proof evaluators (S 5; rules E1 to E6). This package ships no proof format.

An evaluator reports facts. Whether the proof counts is decided here, so that every condition of
N10 and N11 is checked by this package and not by each evaluator.
"""

from __future__ import annotations

import math
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Literal

from . import _names, _silent
from ._algorithms import ROWS, Refused, public_bytes
from ._encoding import Json, Malformed, b64url_decode, check_json, read_object

type Basis = Literal["standing", "approval"]


@dataclass(frozen=True, kw_only=True)
class ProofContext:
    """What an evaluator may need from the act, which has passed steps 1-6. It may still be
    refused as a replay in step 7 (SP5), so an evaluator must only judge, never act on it."""

    agent: str
    provider: str
    """The provider's bare domain."""
    type: str
    ascription: str
    """The domain in whose name the agent speaks. A proof names the agent, never this (N10)."""
    act_key: Mapping[str, Json]
    act_digest: str
    act_payload: Mapping[str, Json]
    now: int


@dataclass(frozen=True, kw_only=True)
class Facts:
    """What an evaluator established about one proof of its format. A fact left out never counts."""

    verified_for_user: bool | None = None
    """It verifies under its format's rules, with a key bound to that user by your own means."""
    user_id: str | None = None
    """Opaque. If the format scopes it by an issuer, join the two so that no two pairs collide. If you
    accept more than one format, two formats must never give the same `user_id` to different users: for
    example, start each with a label of your own for the format and a separator that no label contains."""
    verified_under_key: Mapping[str, Json] | None = None
    named_agent_id: str | None = None
    named_key: Mapping[str, Json] | None = None
    """The key the proof names, as a JWK. If your format names a key by a digest, compare that digest
    with `ProofContext.act_key` yourself, and report the act key here only if the digest is a
    cryptographic hash of 256 bits or more over the key's type, its parameter set and its public key
    bytes (the RFC 7638 thumbprint with SHA-256 is one). A key identifier, a label, or a shorter or
    truncated digest names no key. This package cannot check that for you."""
    valid_from: float | None = None
    """In date if at most now plus the policy's skew. Leave it out if the proof has no start."""
    valid_until: float | None = None
    """In date if after now. A proof without an end never counts."""
    covers_act: bool | None = None
    kind: Basis | None = None
    approved_act_digest: str | None = None
    user_tied_to_act_by_local_state: bool | None = None
    bearer: bool | None = None
    """True if any holder could present it."""
    issued_for_access: bool | None = None
    """True if it was issued for access to a resource: an access token, AAuth's auth token included.
    Such a credential is the user's yes to requests, not to acts: it never counts by naming the act
    key, only by naming the agent identifier, with a scope you read as covering acts (N11). You must
    say True or False: left out, the proof does not count."""


type ProofEvaluator = Callable[[str, ProofContext], Facts | None]
"""Returns None if the proof is not of its format."""
type AsyncProofEvaluator = Callable[[str, ProofContext], Awaitable[Facts | None]]



def _is_the_act_key(jwk: object, act_key: Mapping[str, Json]) -> bool | None:
    """E6 (N11): True if this is the act key, False if it is shown to differ, None if neither is shown.

    Another type or parameter set differs, whether or not the key can be decoded. Within the act key's
    own, only decoded bytes decide: a key that cannot be decoded could be the act key written differently.
    """
    alg = act_key["alg"]
    assert isinstance(alg, str)
    row = ROWS[alg]
    if not isinstance(jwk, Mapping):
        return None
    kty = _silent.given_name(jwk.get("kty"))
    if kty is None or kty != row.kty:
        return None if kty is None else False
    member, ours = ("alg", alg) if row.crv is None else ("crv", row.crv)
    parameter_set = _silent.given_name(jwk.get(member))
    if parameter_set is None or parameter_set != ours:
        return None if parameter_set is None else False
    try:
        return public_bytes(row, jwk) == public_bytes(row, act_key)
    except Refused:
        return None


def _date(value: object) -> float | None:
    """A finite number, as binary64; None for anything else."""
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    try:
        date = _silent.as_time(value)
    except OverflowError:  # an integer no double can hold
        return None
    return date if math.isfinite(date) else None


def _is_user_id(value: object) -> bool:
    try:
        check_json(value)
    except Malformed:
        return False
    return isinstance(value, str) and value != ""


def proof_counts(
    facts: Facts, context: ProofContext, listed: bool, latest_start: float
) -> bool:
    """E3. Every condition must hold; a missing or ill-typed fact fails its condition.

    `latest_start` is now + skew. The skew never lengthens a proof's end."""
    if _is_the_act_key(facts.verified_under_key, context.act_key) is not False:
        return False
    if (
        facts.verified_for_user is not True
        or facts.bearer is not False
        or not isinstance(facts.issued_for_access, bool)
        or facts.covers_act is not True
        or not _is_user_id(facts.user_id)
    ):
        return False
    names_agent = isinstance(facts.named_agent_id, str) and facts.named_agent_id == context.agent
    if not names_agent and (
        facts.issued_for_access or _is_the_act_key(facts.named_key, context.act_key) is not True
    ):
        return False
    end = _date(facts.valid_until)
    if end is None or not context.now < end:
        return False
    if facts.valid_from is not None:
        start = _date(facts.valid_from)
        if start is None or not start <= latest_start:
            return False
    if facts.kind == "standing":
        return listed
    if facts.kind == "approval":
        return (
            facts.approved_act_digest == context.act_digest
            and facts.user_tied_to_act_by_local_state is True
        )
    return False


def is_never_a_proof(proof: str) -> bool:
    """E4 (N11): a compact JWS whose `typ` is the act's or the agent token's."""
    segments = proof.split(".")
    if len(segments) != 3:
        return False
    try:
        header = read_object(b64url_decode(segments[0]))
    except Malformed:
        return False
    return header.get("typ") in (_names.ACT_TYP, _names.TOKEN_TYP)
