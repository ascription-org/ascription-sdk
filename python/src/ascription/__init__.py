"""DRAFT. Not reviewed by any outside cryptographer. Not for production use.

Create and verify Ascription acts, as the specification, version 3.7.0, describes them.

The provider's side is separate (`from ascription.provider import issue_agent_token`), and so is the
one function of an ascription domain's holder (`from ascription.domain import make_ascription_file`).
"""

from ._names import TYPE_AAUTH
from .config import (
    AcceptEntry,
    AscriptionPair,
    AscriptionPin,
    PinnedAscriptions,
    PinnedKeys,
    Policy,
    Recipient,
    pinned_ascriptions,
    pinned_keys,
)
from .create import CreatedAct, attach_proofs, create_act
from .errors import AscriptionError
from .proofs import AsyncProofEvaluator, Facts, ProofContext, ProofEvaluator
from .signer import Signer, signer_from_private_key
from .store import AsyncStore, OneProcessMemoryStore, Store
from .verify import AsyncVerifier, Delegator, Invalid, Note, Record, Result, Valid, Verifier

__all__ = [
    "TYPE_AAUTH",
    "AcceptEntry",
    "AscriptionError",
    "AscriptionPair",
    "AscriptionPin",
    "AsyncProofEvaluator",
    "AsyncStore",
    "AsyncVerifier",
    "CreatedAct",
    "Delegator",
    "Facts",
    "Invalid",
    "Note",
    "OneProcessMemoryStore",
    "PinnedAscriptions",
    "PinnedKeys",
    "Policy",
    "ProofContext",
    "ProofEvaluator",
    "Recipient",
    "Record",
    "Result",
    "Signer",
    "Store",
    "Valid",
    "Verifier",
    "attach_proofs",
    "create_act",
    "pinned_ascriptions",
    "pinned_keys",
    "signer_from_private_key",
]
