"""DRAFT. Not reviewed by any outside cryptographer. Not for production use.

The provider's side: issue agent tokens and write the key file. Separate on purpose: agents and
relying parties never need it, and the signer here holds the provider's key."""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from typing import NamedTuple

from . import _names, _silent
from ._algorithms import PublicKey, Refused, own_members
from ._clock import MAX, Clock, system_clock
from ._encoding import Json, Malformed, b64url_encode, check_json, write_json
from ._identifiers import agent_identifier_fault, is_domain, provider_domain
from .create import _check_lifetime, clock_reading
from .errors import AscriptionError
from .signer import Signer, checked_public_key, sign_compact, signer_key

MAX_TOKEN_LIFETIME_SECONDS = 86400


class IssuedToken(NamedTuple):
    agent_token: str
    agent_id: str


def issue_agent_token(
    *,
    signer: Signer,
    issuer: str,
    kid: str,
    agent_public_jwk: Mapping[str, Json],
    ascription_domain: str,
    agent_id: str | None = None,
    lifetime_seconds: int | None = None,
    now: Clock | None = None,
) -> IssuedToken:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Vouch for an agent's key, for one hour unless `lifetime_seconds` says otherwise.

    `ascription_domain` is the domain in whose name this agent may sign acts, written as the token's
    mark: this provider's own domain, or a customer's. There is no default, because the mark is the
    provider's own decision for this agent. Duties that nothing here can check (N18):

    - Mark a domain only at the request of the party that proved to you that it controls the domain,
      and never from a value that an agent or a tenant supplies, or because the domain's file names you.
    - Never mark one agent identifier for two domains, not one after the other either. A renewal with
      `agent_id` passes the same domain as before; another domain is another agent.
    - Stop marking for a domain when that party ends the arrangement, or no longer controls it.

    Without `agent_id`, the token names a new agent, from 128 random bits (N3). To renew a token,
    give the agent's existing identifier. Never give one that belonged to another agent: old records
    and unexpired standing proofs that name it would then point at the new one (S 6).

    The key may have only its type's own members: the token travels with every act, and a `kid`,
    say, could carry a user's name (N4).

    `now` gives the time in whole seconds; the default is the system's clock. It weakens no check: a
    provider whose clock is wrong makes tokens that recipients refuse.
    """
    return _issue(
        signer=signer,
        issuer=issuer,
        kid=kid,
        agent_public_jwk=agent_public_jwk,
        ascription_domain=ascription_domain,
        agent_id=agent_id,
        lifetime_seconds=3600 if lifetime_seconds is None else lifetime_seconds,
        now=system_clock if now is None else now,
        jti=b64url_encode(secrets.token_bytes(16)),
    )


def _issue(
    *,
    signer: Signer,
    issuer: str,
    kid: str,
    agent_public_jwk: Mapping[str, Json],
    ascription_domain: str,
    agent_id: str | None,
    lifetime_seconds: int,
    now: Clock,
    jti: str,
) -> IssuedToken:
    """`issue_agent_token` with the token's `jti` given. For tests only."""
    key = signer_key(signer)
    seconds = clock_reading(now)
    domain = provider_domain(issuer)
    if domain is None:
        raise AscriptionError("input.issuer", "not `https://` and a provider's domain, exactly")
    if not is_domain(ascription_domain):
        raise AscriptionError("input.ascription-domain", "not a domain name in its exact form (A.3)")
    if not isinstance(kid, str) or not kid:
        raise AscriptionError("input.kid", "kid is a non-empty string")
    agent_key = checked_public_key(agent_public_jwk, "input.agent-key")
    if set(agent_public_jwk) != set(own_members(agent_key.alg)):
        raise AscriptionError("input.agent-key", "the agent's key has a member not its type's own")
    if agent_key.raw == key.raw:
        raise AscriptionError("input.agent-key", "the agent's key is the provider's own key (N6)")
    _check_lifetime(lifetime_seconds, MAX_TOKEN_LIFETIME_SECONDS, "input.lifetime")
    if seconds + lifetime_seconds > MAX:
        raise AscriptionError("input.lifetime", "exp would be a number not every language can hold")
    if agent_id is None:
        agent_id = f"aauth:{b64url_encode(secrets.token_bytes(16))}@{domain}"
    elif not isinstance(agent_id, str) or agent_identifier_fault(agent_id, domain) is not None:
        raise AscriptionError("input.agent-id", "not an agent identifier of this issuer")
    try:
        header = write_json({"alg": key.alg, "typ": _names.TOKEN_TYP, "kid": kid})
    except Malformed:
        raise AscriptionError("input.kid", "kid is not a well-formed string") from None
    claims: dict[str, Json] = {
        "iss": issuer,
        "dwk": _names.TOKEN_DWK,
        "sub": agent_id,
        "cnf": {"jwk": {name: agent_public_jwk[name] for name in own_members(agent_key.alg)}},
        _names.MARK_CLAIM: ascription_domain,
        "jti": jti,
        "iat": seconds,
        "exp": seconds + lifetime_seconds,
    }
    payload = write_json(claims)
    return IssuedToken(sign_compact(signer, key, header, payload)[1], agent_id)


class KeyFile(NamedTuple):
    metadata: str
    key_set: str


def make_key_file(
    *, issuer: str, jwks_uri: str, keys: Sequence[Mapping[str, Json]]
) -> KeyFile:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    The two texts a provider publishes, from public keys that each have `alg` and `kid`.

    Serve `metadata` at `{issuer}/.well-known/aauth-agent.json` and `key_set` at `jwks_uri`. This
    writes no file and opens no connection. An empty list withdraws every key.

    Removing a key withdraws it only for relying parties that fetch the file, and only once their
    cached copy is too old (N7). One that pinned the key never sees its removal (S 6). Verifying by
    fetching this file is not in this version of the package.
    """
    if provider_domain(issuer) is None:
        raise AscriptionError("input.issuer", "not `https://` and a provider's domain, exactly")
    if not isinstance(jwks_uri, str) or not _silent.is_jwks_uri(jwks_uri):
        raise AscriptionError("input.jwks-uri", "not a plain https URL with a path")
    if isinstance(keys, str | bytes) or not isinstance(keys, Sequence):
        raise AscriptionError("input.keys", "keys must be a list of public JWKs")
    written: list[Json] = []
    names: set[tuple[str, str]] = set()
    for jwk in keys:
        entry = _published(jwk)
        name = (str(entry["kid"]), str(entry["alg"]))
        if name in names:
            raise AscriptionError("input.keys", "two keys have the same kid and alg")
        names.add(name)
        written.append(entry)
    metadata = write_json({"issuer": issuer, "jwks_uri": jwks_uri})
    return KeyFile(metadata.decode("utf-8"), write_json({"keys": written}).decode("utf-8"))


def _published(jwk: object) -> dict[str, Json]:
    if not isinstance(jwk, Mapping) or not all(isinstance(value, str) for value in jwk.values()):
        raise AscriptionError("input.keys", "a key is an object of strings")
    try:
        check_json(jwk)
        key = PublicKey.from_jwk(jwk, to_verify=False)
    except (Malformed, Refused):
        raise AscriptionError("input.keys", "a key fails the checks of Appendix B") from None
    members = (*own_members(key.alg), "kid")
    if set(jwk) != set(members):
        raise AscriptionError("input.keys", "a key has a member not its type's own, or no kid")
    if not jwk["kid"]:
        raise AscriptionError("input.keys", "a kid is not empty")
    return {name: jwk[name] for name in members}
