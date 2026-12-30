"""Every name this package reads or writes on the wire, in one place (rule G5)."""

# The names of a draft: none is registered, and a later version may change one.
ACT_TYP = "ascription-act+jwt"
ACT_MEMBER = "signed_act"
TOKEN_MEMBER = "agent_token"
PROOFS_MEMBER = "proofs"
PROOFS_CLAIM = "proof_digests"
NONCE_CLAIM = "nonce"
MARK_CLAIM = "ascription_domain"
THREAD_CLAIM = "thread"
REPLY_CLAIM = "in_reply_to"
TYPE_AAUTH = "aauth-1.0-draft-00"
WIRE_NAMES = (
    ACT_TYP, ACT_MEMBER, TOKEN_MEMBER, PROOFS_MEMBER, PROOFS_CLAIM,
    NONCE_CLAIM, MARK_CLAIM, THREAD_CLAIM, REPLY_CLAIM, TYPE_AAUTH,
)  # fmt: skip

# Fixed by the specification's text (N17, N19).
ASCRIPTION_CLAIM = "ascription"
DOMAIN = "domain"
TYPES = "types"
TYPE = "type"
PROVIDER = "provider"

# The claim names of an act (S 3), which an application's claims must not use, and the mark. A
# recipient does not read a mark in an act; it is refused there all the same, since it could only mislead.
ACT_CLAIMS = frozenset(
    {"iss", "aud", "iat", "exp", "jti", ASCRIPTION_CLAIM, NONCE_CLAIM, PROOFS_CLAIM, THREAD_CLAIM, REPLY_CLAIM}
)

# Fixed by the pinned AAuth draft.
TOKEN_TYP = "aa-agent+jwt"
TOKEN_DWK = "aauth-agent.json"
REFUSED_HEADER = frozenset({"crit", "b64"})  # A.2, in the act and in the token
FORBIDDEN_ACT_HEADER = frozenset({"jwk", "jku", "kid", "x5u", "x5c"})  # N6
PRIVATE_JWK_MEMBERS = frozenset({"d", "priv"})  # A.3
