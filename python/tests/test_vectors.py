"""The shared vectors and the suite's own cases."""

from __future__ import annotations

import pathlib
import subprocess
import sys
from typing import Any

import pytest
import vectors

CHECK = vectors.load("check")["cases"]
PINNED = vectors.load("key_sets")["pinned"]
OUTSIDE = set(vectors.manifest()["outside_conformance"])


def _ids(case: dict[str, Any]) -> str:
    return str(case["id"])


def test_every_file_has_the_manifest_hash_and_size() -> None:
    assert len(CHECK) == 494 and len(PINNED) == 21
    assert len(vectors.load("addresses")) > 0


def test_the_suite_is_found_around_this_folder_or_beside_it(tmp_path: pathlib.Path) -> None:
    here = tmp_path / "python"
    assert vectors.suite_directory(here) == tmp_path / "ascription-sdk" / "suite"
    (tmp_path / "suite").mkdir()
    (tmp_path / "suite" / "manifest.json").touch()
    assert vectors.suite_directory(here) == tmp_path / "suite"


def test_t17_an_unknown_member_stops_the_runner_and_other_nonces_are_never_loaded() -> None:
    with pytest.raises(vectors.UnknownMember):
        vectors.stop_on_unknown([{**CHECK[0], "new": 1}], vectors.CHECK_MEMBERS)
    case = vectors.check_case("nonce-issued-for-another-use")
    assert case["noncesIssuedForOtherUses"]
    assert vectors.check_row(case) == {"valid": False, "step": 5, "reason": "step5.nonce"}


@pytest.mark.parametrize("case", CHECK, ids=_ids)
def test_check(case: dict[str, Any]) -> None:
    if case["id"] in OUTSIDE:
        pytest.skip("outside conformance: valid only under an SLH-DSA opt-in")
    row, expect = vectors.check_row(case), case["expect"]
    if expect["fetches"] or case["cachedDocuments"]:
        # Rule T16: this verdict needs a document. Nothing is fetched here, so the act is never valid.
        assert row["valid"] is False
        pytest.skip("the expected verdict needs a fetched or cached document; invalid here, as it must be")
    assert row["valid"] == expect["valid"], row
    if expect["valid"]:
        assert row["tier"] == expect["tier"]
        assert _as_sets(row["record"]) == _as_sets(expect["record"])


def _as_sets(record: dict[str, Any]) -> dict[str, Any]:
    delegators = sorted((d["id"], sorted(d["basis"])) for d in record["delegators"])
    return {**record, "delegators": delegators}


@pytest.mark.parametrize("case", PINNED, ids=_ids)
def test_pinned(case: dict[str, Any]) -> None:
    row = vectors.pinned_row(case)
    assert row["configuration"] == case["configuration"]
    if row["configuration"] == "accepted":
        assert row["valid"] == case["verdict"]["valid"]


def test_the_shared_comparer_finds_no_failure(tmp_path: pathlib.Path) -> None:
    """The comparer judges every part of the results file; a cross file is judged on ourselves.

    The one part an everyday run leaves out is `decodes` (rule T15), so its absence must be the only
    finding. `vectors.py --full` writes the file that has it."""
    mine, crossed = tmp_path / "results.json", tmp_path / "cross.json"
    vectors.write(mine, vectors.results())
    vectors.write(crossed, vectors.cross_file(mine.read_bytes()))
    script = str(vectors.SUITE / "compare.py")
    reference = [] if vectors.REFERENCE is None else ["--reference", vectors.REFERENCE]
    run = subprocess.run(
        [sys.executable, "-I", script, *reference, mine, mine, "--cross", crossed, crossed],
        capture_output=True,
        text=True,
        check=False,
    )
    found = {line.strip() for line in run.stdout.splitlines() if line.startswith("  FAIL")}
    assert found == {"FAIL decodes: no result"}, run.stdout + run.stderr
