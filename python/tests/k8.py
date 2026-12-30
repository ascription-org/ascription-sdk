"""Rules K8 and T15: the strings both SDKs answer, and the two checks on this SDK's own answers.

Slow on all 100,058 lines, so only `python tests/vectors.py --full` does that. The tests take a few.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from collections.abc import Iterable, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ascription._k8_ed25519_decodes import decodes

MESSAGE = b"SYNTHETIC k8 message"


def seed(number: int) -> bytes:
    return hashlib.sha256(f"SYNTHETIC python sdk k8 key {number}. Never use.".encode()).digest()


def lines(suite: pathlib.Path) -> list[bytes]:
    """Every line of the shared file, once its hash is right."""
    given = json.loads((suite / "ed25519-decodes.json").read_bytes())
    prefix, count = given["random"]["prefix"], given["random"]["count"]
    result = [bytes.fromhex(entry["hex"]) for entry in given["edge"]]
    result += [hashlib.sha256(f"{prefix}{i}".encode()).digest() for i in range(count)]
    assert len(result) == given["total"]
    assert hashlib.sha256(b"".join(result)).hexdigest() == given["sha256_of_all_lines"]
    return result


def answers(strings: Iterable[bytes]) -> str:
    return "".join("1" if decodes(string) else "0" for string in strings)


def library_keys_that_pass(count: int) -> int:
    """How many of the public keys that the library makes from synthetic seeds decode. All must."""
    return sum(
        decodes(Ed25519PrivateKey.from_private_bytes(seed(i)).public_key().public_bytes_raw())
        for i in range(count)
    )


def library_verifies(string: bytes) -> bool:
    """Whether the library accepts one fixed, ordinary signature under this string."""
    signature = Ed25519PrivateKey.from_private_bytes(seed(0)).sign(MESSAGE)
    try:
        Ed25519PublicKey.from_public_bytes(string).verify(signature, MESSAGE)
    except (InvalidSignature, ValueError):
        return False
    return True


def report(strings: Sequence[bytes], given: str) -> None:
    refused = [string for string, answer in zip(strings, given, strict=True) if answer == "0"]
    failed = sum(not library_verifies(string) for string in refused)
    print(f"decodes: {given.count('1')} of {len(given)} lines decode, {len(refused)} are refused")
    print(f"refused lines on which the library's verify fails: {failed} of {len(refused)}")
    print(f"library-made keys that pass the test: {library_keys_that_pass(10_000)} of 10000")
