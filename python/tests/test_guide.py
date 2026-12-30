"""Runs the Python blocks of the shared guide, read in place, as one program (rule T14)."""

from __future__ import annotations

import ast
import os
import pathlib
import re
import sys
from types import FrameType
from typing import Any

import vectors

from ascription import Valid

GUIDE = pathlib.Path(
    os.environ.get("ASCRIPTION_SDK_GUIDE", vectors.SUITE.parent / "guide" / "GUIDE.md")
)
BLOCK = re.compile(r"^```python guide:([a-z-]+)\n(.*?)^```$", re.MULTILINE | re.DOTALL)
IDS = [
    "provider-key", "key-file", "ascription-file", "agent-key", "issue-token", "send",
    "verifier", "check", "permissions", "replay", "store-test",
]  # fmt: skip


def test_every_line_of_the_guide_runs_and_does_what_it_says() -> None:
    blocks = BLOCK.findall(GUIDE.read_text(encoding="utf-8"))
    assert [name for name, _ in blocks] == IDS
    source = "\n".join(text for _, text in blocks)

    calls: list[tuple[Any, Any, Any]] = []
    names: dict[str, Any] = {"__name__": "guide"}

    def your_own_rules(record: Any, payload: Any) -> None:
        calls.append((names["result"], record, payload))
        assert "second" not in names

    names["your_own_rules"] = your_own_rules
    ran: set[int] = set()

    def trace(frame: FrameType, event: str, _: object) -> Any:
        if frame.f_code.co_filename != "guide":
            return None
        ran.add(frame.f_lineno)
        return trace

    code = compile(source, "guide", "exec")
    before = sys.gettrace()
    sys.settrace(trace)
    try:
        exec(code, names)
    finally:
        sys.settrace(before)
    statements = {n.lineno for n in ast.walk(ast.parse(source)) if isinstance(n, ast.stmt)}
    assert statements <= ran, "a statement of the guide does not run"

    result, issued, second = names["result"], names["issued"], names["second"]
    assert isinstance(result, Valid)
    assert result.record.provider == result.record.ascription == "operator.example"
    assert result.record.agent == issued.agent_id and result.tier == "provider alone"
    assert calls == [(result, result.record, result.payload)]
    assert not second.valid and second.step == 7
    assert f"{second.step} {second.reason}" in source  # the answer the guide prints beside it
    assert {check.outcome for check in names["report"].checks} == {"pass"}
