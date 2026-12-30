"""The forms of a domain, a provider's `iss` and an agent identifier (A.3, step 3, N19).

Every form is checked on the string as it was received. No URL parser is used and nothing is
normalised (rule V8).
"""

from __future__ import annotations

import re
from typing import TypeGuard

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_LAST_LABEL = r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
_DOMAIN = re.compile(rf"(?:{_LABEL}\.)+{_LAST_LABEL}")
_LOCAL = re.compile(r"[A-Za-z0-9\-_+.]{1,255}")
_SCHEME = "aauth:"
_HTTPS = "https://"
_NEVER_FETCHED = frozenset({"invalid", "test", "localhost"})


def is_domain(value: object) -> TypeGuard[str]:
    """The form A.3 gives for the host of a provider's `iss`, and N17 for an ascription domain."""
    return isinstance(value, str) and len(value) <= 253 and _DOMAIN.fullmatch(value) is not None


def provider_domain(iss: object) -> str | None:
    """The characters after `https://`, or None if `iss` does not have A.3's exact form."""
    if not isinstance(iss, str) or not iss.startswith(_HTTPS):
        return None
    domain = iss[len(_HTTPS) :]
    return domain if is_domain(domain) else None


def is_never_fetched(domain: str) -> bool:
    """N19: a name under such a last label is usable only where a pin is held."""
    return domain.rpartition(".")[2] in _NEVER_FETCHED


def agent_identifier_fault(sub: str, domain: str) -> str | None:
    """None if `sub` is an agent identifier under `domain`; else a short name for what is wrong."""
    before, at, after = sub.rpartition("@")
    if not at:
        return "no-at"
    if not before.startswith(_SCHEME):
        return "scheme"
    if _LOCAL.fullmatch(before.removeprefix(_SCHEME)) is None:
        return "local"
    return None if after == domain else "host"


def is_agent_identifier(value: str) -> bool:
    domain = value.rpartition("@")[2]
    return is_domain(domain) and agent_identifier_fault(value, domain) is None
