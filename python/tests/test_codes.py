"""Rules R6 and R7: this package uses no code outside suite/codes.json. And what its source must not hold."""

from __future__ import annotations

import ast
import inspect
import json
import pathlib
import re

import vectors

import ascription
import ascription.domain
import ascription.provider
import ascription.testing
from ascription import _names

CODES = json.loads((vectors.SUITE / "codes.json").read_bytes())
SOURCE = pathlib.Path(__file__).resolve().parent.parent / "src" / "ascription"
CODE = re.compile(r"(?:step[0-9]|unavailable|config|input|signer|token)\.[a-z0-9-]+")

# Codes the source puts together from parts.
SHARED_TIMES = {"times", "iat", "exp", "exp-not-after-iat", "lifetime"}
BUILT = (
    {f"step{step}.{name}" for step in (2, 5) for name in SHARED_TIMES}
    | {"step2.nbf"}
    | {f"step3.{name}" for name in ("no-at", "scheme", "local", "host")}
    | {"step2.token-signature", "step2.token-signature-form"}
    | {"step4.signature", "step4.signature-form", "unavailable.clock", "unavailable.store"}
)


def test_every_code_is_in_the_shared_list() -> None:
    used: set[str] = set(BUILT)
    for path in SOURCE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if CODE.fullmatch(node.value):
                    used.add(node.value)
    assert used <= CODES["reasons"].keys() | CODES["errors"].keys()


def test_every_reason_the_suite_provokes_is_listed() -> None:
    results = vectors.results()
    rows = [*results["check"].values(), *results["own"].values()]
    assert {row["reason"] for row in rows if not row["valid"]} <= CODES["reasons"].keys()


def test_v8_and_w5_the_source_has_no_url_parser_and_opens_no_connection() -> None:
    allowed = {
        "__future__", "ascription", "asyncio", "base64", "collections", "cryptography", "dataclasses",
        "enum", "hashlib", "inspect", "json", "math", "re", "secrets", "threading", "time", "types",
        "typing",
    }  # fmt: skip
    imported: set[str] = set()
    for path in SOURCE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                imported |= {alias.name.partition(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                imported.add(str(node.module).partition(".")[0])
    assert imported <= allowed


def test_no_name_code_or_sentence_calls_the_provider_an_operator() -> None:
    for path in SOURCE.glob("*.py"):
        text = path.read_text(encoding="utf-8").replace("operator.example", "")
        assert "operator" not in text.lower(), path.name


def test_g5_a_wire_name_is_spelled_in_one_place() -> None:
    assert len(set(_names.WIRE_NAMES)) == 10
    ordinary = {"nonce", "thread", "proofs", "in_reply_to"}  # names of arguments and members too
    for path in SOURCE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and path.name != "_names.py":
                assert node.value not in set(_names.WIRE_NAMES) - ordinary, path.name


def test_every_entry_point_starts_with_the_draft_warning() -> None:
    warning = "DRAFT. Not reviewed by any outside cryptographer. Not for production use."
    modules = (ascription, ascription.provider, ascription.domain, ascription.testing)
    calls = (
        ascription.create_act, ascription.attach_proofs, ascription.Verifier, ascription.AsyncVerifier,
        ascription.pinned_keys, ascription.pinned_ascriptions, ascription.signer_from_private_key,
        ascription.OneProcessMemoryStore, ascription.provider.issue_agent_token,
        ascription.provider.make_key_file, ascription.domain.make_ascription_file,
        ascription.testing.check_store, ascription.testing.check_store_async,
    )  # fmt: skip
    for entry in (*modules, *calls):
        assert (inspect.getdoc(entry) or "").splitlines()[0] == warning, entry
