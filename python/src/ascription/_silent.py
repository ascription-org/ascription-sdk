"""Every point where the specification text is, or was, silent, in one place.

Nothing else in the package decides such a point, so a changed rule is a change here. "SP" is the
shared rule (rules/SILENT-POINTS.md). "Reading" is this SDK's own, made from the text alone before any
code was written.

The specification has since answered most of them, those marked "settled". Version 3.7.0 answers none
of the others. Still provisional: SP5, SP6, SP11, SP12, SP13 and SP14.

Settled, and needing no code: 11 and 21 (SP9; see ``config.pinned_keys``), 12 (an act's times are not
compared with its token's), 18 (the provider is read from the decoded string). Readings that need no code: 15, 19, 20.
"""

from __future__ import annotations

import math
import re

from ._identifiers import provider_domain

# --- 1, SP3, settled (A.2). Times are compared as IEEE 754 binary64, sums and differences included.


def as_time(value: int | float) -> float:
    return float(value)


def latest_start(now: int, skew: float) -> float:
    return float(now) + float(skew)


def lifetime(iat: float, exp: float) -> float:
    return exp - iat


# --- 2, SP1, settled (A.2). Non-zero unused bits in base64url are refused, in every place base64url is read.
REFUSE_UNUSED_BITS = True

# --- 3, SP11. The recipient's own origin: a strict form, no URL parser, no normalising. The reading also
# allowed an IPv6 literal.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_ORIGIN = re.compile(rf"https://{_LABEL}(?:\.{_LABEL})*(?::([1-9][0-9]{{0,4}}))?")


def is_origin(value: str) -> bool:
    match = _ORIGIN.fullmatch(value)
    if match is None:
        return False
    port = match.group(1)
    return port is None or (int(port) <= 65535 and port != "443")


# --- 3, SP2, settled (N16). A group identifier. The reading also allowed a port and every path character
# of RFC 3986.
_GROUP_PATH = re.compile(r"/[A-Za-z0-9\-._~/]+")


def is_group_identifier(value: str) -> bool:
    host, slash, path = value.removeprefix("https://").partition("/")
    return (
        provider_domain("https://" + host) is not None
        and value == f"https://{host}{slash}{path}"
        and _GROUP_PATH.fullmatch(slash + path) is not None
        and not any(segment in (".", "..") for segment in path.split("/"))
    )


# --- SP12. The `jwks_uri` a provider writes: the same narrow form.
def is_jwks_uri(value: str) -> bool:
    return is_group_identifier(value)


# --- 4, SP4, settled (A.3). `nbf` in the agent token, if present, is a number and at most now + skew: A.3 verifies per
# the pin, and the pin per RFC 7519 (4.1.5).
def token_nbf_is_checked() -> bool:
    return True


# In the act, `nbf` is an application claim (step 5).
def act_nbf_is_checked() -> bool:
    return False


# --- 5. A small-order `R` is accepted if the library accepts it. No check here refuses it.
REFUSE_SMALL_ORDER_R = False

# --- 6, SP7, settled (A.2). Duplicate member names are refused at every depth (False: outermost object only).
DUPLICATES_AT_EVERY_DEPTH = True

# --- 7, SP8, settled (A.2). A leading byte order mark is refused.
REFUSE_BYTE_ORDER_MARK = True

# --- 8, SP4, settled (A.3). A token without `jti`, or with a malformed one, is not refused for it: no code reads its
# `jti` or `ps`.

# --- 9, settled (A.2, A.3). Header members and JWK members that no rule names are ignored: no code reads
# them.

# --- 10, SP10, settled (S 4). Bounds. The outermost value is at depth 0; a value of any kind deeper than 32 is refused.
# The reading counted from 1 and refused one array more; the shared vectors settle it.
MAX_BUNDLE_BYTES = 262144
MAX_PROOFS = 32
MAX_DEPTH = 32
OUTERMOST_DEPTH = 0

# --- 13. A check that could not be made: invalid, with a reason under this prefix.
UNAVAILABLE = "unavailable."


# --- 14, SP5. Evaluators run before the commit, so they also see acts that step 7 then refuses. OPEN
# (D3): the reading runs them after it, inside step 8. Return False to switch to the reading.
def evaluators_run_before_commit() -> bool:
    return True


# --- SP6. An evaluator that fails: its proof does not count, the act stays valid, a note says so.
# Built in ``verify._count``.


# --- 16. The store keeps a replay key until `exp` plus skew, rounded up to a whole second.
# RULES.md S2 now fixes the same.
def keep_until(exp: float, skew: float) -> int:
    return math.ceil(exp + skew)


# --- 17. Two user identifiers are one user only if the strings are equal. No Unicode normalising.
def same_user(a: str, b: str) -> bool:
    return a == b


# --- SP13. In a key that an evaluator reports, a `kty`, `crv` or `alg` that is not a string gives no type
# or parameter set. SP14: one that is a string is compared exactly, letter case included.
def given_name(value: object) -> str | None:
    return value if isinstance(value, str) else None


# --- Found while building.
# 23, now rule V5: `verified_at` is a whole number of seconds, rounded down by the default clock.
# 24, now rule E4: a string whose JWS header carries the act's or the token's `typ` is never offered to an
#     evaluator, since N11 says neither is ever a proof.
