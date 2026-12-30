"""What a relying party configures: who it is, its policy and what it pinned: provider keys and
which providers an ascription domain uses."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import TypedDict

from . import _names, _silent
from ._algorithms import AVAILABLE, ROWS
from ._encoding import Json, Malformed, b64url_decode, check_json, freeze_object
from ._identifiers import is_agent_identifier, is_domain
from .errors import AscriptionError


@dataclass(frozen=True, kw_only=True)
class Recipient:
    """The relying party's own identifiers (S 3, To).

    Give `origin` only if this relying party alone answers for it. An entry of `group_ids` that
    does not have the form N16 requires is not counted, as N16 says; it is not an error.
    """

    agent_id: str | None = None
    origin: str | None = None
    group_ids: Iterable[str] | None = ()

    def __post_init__(self) -> None:
        if self.agent_id is None and self.origin is None:
            raise AscriptionError("config.recipient", "an agent identifier or an origin is needed")
        if self.agent_id is not None and not (
            isinstance(self.agent_id, str) and is_agent_identifier(self.agent_id)
        ):
            raise AscriptionError("config.recipient", "not an agent identifier")
        if self.origin is not None and not (
            isinstance(self.origin, str) and _silent.is_origin(self.origin)
        ):
            raise AscriptionError("config.recipient", "not an https origin in its exact form")
        groups = () if self.group_ids is None else self.group_ids
        object.__setattr__(self, "group_ids", _strings(groups, "group_ids", "config.recipient"))

    @property
    def own_identifiers(self) -> frozenset[str]:
        own = {value for value in (self.agent_id, self.origin) if value is not None}
        return frozenset(own | {g for g in self.group_ids or () if _silent.is_group_identifier(g)})

    @property
    def replay_identifier(self) -> str:
        """Step 7: the agent identifier, or the origin if there is none; never a group."""
        value = self.agent_id if self.agent_id is not None else self.origin
        assert value is not None
        return value


class LeftOut(Enum):
    """The default of a setting that has no value of its own: no policy on this point."""

    LEFT_OUT = "left out"


LEFT_OUT = LeftOut.LEFT_OUT


class AcceptEntry(TypedDict, total=False):
    """One entry of `Policy.accept`. A name left out is not restricted, so an entry that names
    nothing accepts every act. Names are compared as exact strings and their form is not judged:
    `https://operator.example` is no provider's name, and never matches."""

    ascription: str
    provider: str
    """The provider's bare domain."""
    type: str


@dataclass(frozen=True, kw_only=True)
class Policy:
    """Defaults are the specification's (S 4). An empty list of entries or algorithms accepts none.

    `accept` left out refuses nothing by policy. Given, an act passes if one entry matches all that
    entry names. It is a second filter: an act also needs an ascription pin and a pinned key.

    Leave a setting out, or give it a real value. `None` is refused (rule P5), so that a setting that
    failed to load cannot quietly weaken a check."""

    accept: Iterable[AcceptEntry] | LeftOut = LEFT_OUT
    act_algs: Iterable[str] | LeftOut = LEFT_OUT
    token_algs: Iterable[str] | LeftOut = LEFT_OUT
    require_nonce: bool = False
    skew_seconds: float = 60
    max_act_lifetime_seconds: float = 300
    max_token_lifetime_seconds: float = 86400
    max_bundle_bytes: int = _silent.MAX_BUNDLE_BYTES
    max_proofs: int = _silent.MAX_PROOFS

    def __post_init__(self) -> None:
        if self.accept is not LEFT_OUT:
            object.__setattr__(self, "accept", _checked_accept(self.accept))
        for name in ("act_algs", "token_algs"):
            value = getattr(self, name)
            if value is not LEFT_OUT:
                strings = _strings(value, name, "config.policy")
                if not strings <= AVAILABLE:
                    raise AscriptionError(
                        "config.alg-not-implemented", f"{name} names an algorithm without code here"
                    )
                object.__setattr__(self, name, strings)
        if not isinstance(self.require_nonce, bool):
            raise AscriptionError("config.policy", "require_nonce must be a bool")
        for name in (
            "skew_seconds",
            "max_act_lifetime_seconds",
            "max_token_lifetime_seconds",
            "max_bundle_bytes",
            "max_proofs",
        ):
            value = getattr(self, name)
            if not _is_bound(value):
                raise AscriptionError("config.policy", f"{name} must be a finite number >= 0")


@dataclass(frozen=True)
class PinnedKeys:
    """Provider keys, by the provider's exact `iss`. Build it with `pinned_keys`."""

    by_issuer: Mapping[str, tuple[Mapping[str, Json], ...]] = field(repr=False)

    def __post_init__(self) -> None:
        """The checks and the read-only copy, so that no instance exists without them."""
        object.__setattr__(self, "by_issuer", _checked_pins(self.by_issuer))

    def select(self, iss: str, kid: str, alg: str) -> Mapping[str, Json] | None:
        """The one key whose `kid` and `alg` equal the token's; None if none or several."""
        found = [
            key
            for key in self.by_issuer.get(iss, ())
            if key.get("kid") == kid and key.get("alg") == alg
        ]
        return found[0] if len(found) == 1 else None


def pinned_keys(keys: Mapping[str, Iterable[Mapping[str, Json]]]) -> PinnedKeys:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Pin provider keys, by issuer: `https://` and the provider's domain. An empty list means that
    provider has no key, so none of its tokens pass.

    An entry that is not a JWK object made of plain JSON data is refused here, loudly. So is a key
    with an `alg` of Appendix B if a public member of it is a string that is not base64url in its one
    spelling (A.2). Any other key that cannot be used, or that shows a private member, fails when a
    token selects it.
    An issuer that is not in A.3's exact form is kept, and matches no valid token.
    A relying party that pinned a key never sees the provider remove it (S 6). Pinned keys say nothing
    about which ascription domains use the provider: see `pinned_ascriptions`.
    """
    return PinnedKeys(keys)  # type: ignore[arg-type]


class AscriptionPair(TypedDict):
    """One pair of an ascription pin. `provider` is required, also where it is the domain itself."""

    provider: str
    type: str


@dataclass(frozen=True)
class AscriptionPin:
    """This domain uses that provider, with this identity type."""

    domain: str
    provider: str
    type: str


@dataclass(frozen=True)
class PinnedAscriptions:
    """Which providers each ascription domain uses. Build it with `pinned_ascriptions`."""

    by_domain: Mapping[str, tuple[AscriptionPin, ...]]

    def __post_init__(self) -> None:
        object.__setattr__(self, "by_domain", _checked_ascriptions(self.by_domain))

    def select(self, domain: str, provider: str, type_name: str) -> AscriptionPin | None:
        wanted = AscriptionPin(domain, provider, type_name)
        return wanted if wanted in self.by_domain.get(domain, ()) else None


def pinned_ascriptions(pins: Mapping[str, Iterable[AscriptionPair]]) -> PinnedAscriptions:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Pin which providers an ascription domain uses: `{domain: [{"provider": ..., "type": ...}]}`.

    It stands in the place of the file that the domain publishes (N19), which this package never
    reads, so an act passes only for a domain that is pinned here. A pin is exclusive: only the pairs
    given for a domain pass, and a domain with an empty list accepts no provider. Such a pin gives no
    key and `pinned_keys` gives no such pin: an agent whose provider is its own ascription domain
    needs that name in both. A relying party that holds a pin never sees a provider or a type leave
    the domain's file (S 6).
    """
    return PinnedAscriptions(pins)  # type: ignore[arg-type]


def _checked_accept(value: object) -> tuple[Mapping[str, str], ...]:
    if isinstance(value, str | bytes | Mapping) or not isinstance(value, Iterable):
        raise AscriptionError("config.policy", "accept must be a list of entries")
    entries = []
    for entry in value:
        if not isinstance(entry, Mapping):
            raise AscriptionError("config.policy", "an entry of accept is not an object")
        if not entry.keys() <= {_names.ASCRIPTION_CLAIM, _names.PROVIDER, _names.TYPE}:
            raise AscriptionError("config.policy", "an entry of accept has an unknown member")
        if not all(isinstance(name, str) for name in entry.values()):
            raise AscriptionError("config.policy", "a name in an entry of accept is a string")
        entries.append(MappingProxyType(dict(entry)))
    return tuple(entries)


def _checked_ascriptions(pins: object) -> Mapping[str, tuple[AscriptionPin, ...]]:
    def refuse(message: str) -> AscriptionError:
        return AscriptionError("config.ascriptions", message)

    if not isinstance(pins, Mapping):
        raise refuse("expected a mapping from domain to a list of pairs")
    pinned: dict[str, tuple[AscriptionPin, ...]] = {}
    for domain, pairs in pins.items():
        if not is_domain(domain):
            raise refuse("not a domain name in its exact form (A.3)")
        if isinstance(pairs, str | bytes | Mapping) or not isinstance(pairs, Iterable):
            raise refuse("expected a list of pairs for each domain")
        checked = []
        for pair in pairs:
            if not isinstance(pair, Mapping) or pair.keys() != {_names.PROVIDER, _names.TYPE}:
                raise refuse("a pair has a provider and a type, and no more")
            provider, type_name = pair[_names.PROVIDER], pair[_names.TYPE]
            if not is_domain(provider):
                raise refuse("a provider is a bare domain name (A.3)")
            if not isinstance(type_name, str):
                raise refuse("a type is a string")
            checked.append(AscriptionPin(domain, provider, type_name))
        pinned[domain] = tuple(checked)
    return MappingProxyType(pinned)


def _checked_pins(keys: object) -> Mapping[str, tuple[Mapping[str, Json], ...]]:
    if not isinstance(keys, Mapping):
        raise AscriptionError("config.keys", "expected a mapping from issuer to a list of JWKs")
    pinned: dict[str, tuple[Mapping[str, Json], ...]] = {}
    for iss, entries in keys.items():
        if not isinstance(iss, str):
            raise AscriptionError("config.keys", "an issuer is a string")
        if isinstance(entries, str | bytes | Mapping) or not isinstance(entries, Iterable):
            raise AscriptionError("config.keys", "expected a list of JWKs for each issuer")
        frozen = []
        for entry in entries:
            if not isinstance(entry, Mapping):
                raise AscriptionError("config.keys", "a pinned entry is not an object")
            try:
                check_json(entry)
            except Malformed as fault:
                raise AscriptionError("config.keys", f"a pinned entry: {fault}") from None
            if not _is_spelled_right(entry):
                raise AscriptionError(
                    "config.keys", "a pinned key has a public member that is not base64url (A.2)"
                )
            frozen.append(freeze_object(entry))
        pinned[iss] = tuple(frozen)
    return MappingProxyType(pinned)


def _is_spelled_right(jwk: Mapping[str, Json]) -> bool:
    """Rule K2. A member that is absent, not a string or of the wrong length is not judged here."""
    alg = jwk.get("alg")
    row = ROWS.get(alg) if isinstance(alg, str) else None
    for name in () if row is None else row.members:
        text = jwk.get(name)
        if isinstance(text, str):
            try:
                b64url_decode(text)
            except Malformed:
                return False
    return True


def _is_bound(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return False
    try:
        return math.isfinite(value) and value >= 0
    except OverflowError:  # an integer no double can hold
        return False


def _strings(value: object, name: str, code: str) -> frozenset[str]:
    if isinstance(value, str | bytes | Mapping) or not isinstance(value, Iterable):
        raise AscriptionError(code, f"{name} must be a collection of strings")
    items = list(value)
    if not all(isinstance(item, str) for item in items):
        raise AscriptionError(code, f"{name} must be a collection of strings")
    return frozenset(items)
