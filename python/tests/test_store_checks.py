"""check_store and check_store_async (rules S5, S6, T11)."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import faulty_stores
import pytest
import vectors
from faulty_stores import names

from ascription.testing import (
    LIMITS,
    SEPARATORS,
    StoreReport,
    check_store,
    check_store_async,
)

FILE = json.loads((vectors.SUITE / "store-checks.json").read_bytes())
IDS = [check["id"] for check in FILE["checks"]]
EXPECT = {store["id"]: store["expect"] for store in FILE["stores"]}


class Async:
    """An async face over a sync store. It yields once before and once after each call."""

    def __init__(self, store: faulty_stores.Good) -> None:
        self.store = store

    async def nonce_is_live(self, nonce: str) -> bool:
        await asyncio.sleep(0)
        return self.store.nonce_is_live(nonce)

    async def commit(self, **given: Any) -> Any:
        if isinstance(self.store, faulty_stores.ReadsThenWrites):
            return await asyncio.to_thread(lambda: self.store.commit(**given))
        await asyncio.sleep(0)
        answer = self.store.commit(**given)
        await asyncio.sleep(0)
        return answer

    async def add_nonce(self, nonce: str) -> None:
        self.store.add_nonce(nonce)


def test_the_checks_are_the_file_s() -> None:
    result = check_store(faulty_stores.Good())
    assert [check.id for check in result.checks] == IDS
    assert list(SEPARATORS) == FILE["separators"]
    assert result.limits == LIMITS and LIMITS in FILE["note"]
    assert faulty_stores.STORES.keys() == EXPECT.keys()


@pytest.mark.parametrize("name", EXPECT)
def test_sync(name: str) -> None:
    result = faulty_stores.report(name)
    assert faulty_stores.row(result) == EXPECT[name], result.checks


@pytest.mark.parametrize("name", EXPECT)
def test_async(name: str) -> None:
    store = faulty_stores.STORES[name]()
    face = Async(store)

    async def run() -> StoreReport:
        if name == "good-without-helpers":
            return await check_store_async(face)
        # One helper is async and one is plain: both are allowed.
        return await check_store_async(face, add_nonce=face.add_nonce, set_time=store.set_time)

    result = asyncio.run(run())
    assert faulty_stores.row(result) == EXPECT[name], result.checks


def _joined(key: Any, at: int) -> Any:
    return (*key[:at], ":".join(key[at : at + 2]), *key[at + 2 :])


@pytest.mark.parametrize("at", range(5))
def test_a_store_that_ignores_one_of_the_five_strings_fails(at: int) -> None:
    store = faulty_stores.ChangesKey(lambda key: (*key[:at], *key[at + 1 :]))
    assert "store.each-part-counts" in names(check_store(store), "fail")


@pytest.mark.parametrize("at", range(4))
def test_a_store_that_joins_only_two_neighbours_fails(at: int) -> None:
    store = faulty_stores.ChangesKey(lambda key: _joined(key, at))
    assert names(check_store(store), "fail") == ["store.parts-not-joined"]


def test_a_store_of_the_other_kind_fails_every_check() -> None:
    good = faulty_stores.Good()
    face: Any = Async(good)
    result = check_store(face, add_nonce=good.add_nonce, set_time=good.set_time)
    assert names(result, "fail") == IDS
    assert all("check_store_async" in check.detail for check in result.checks)
    plain: Any = faulty_stores.Good()
    result = asyncio.run(
        check_store_async(plain, add_nonce=plain.add_nonce, set_time=plain.set_time)
    )
    assert names(result, "fail") == IDS
    assert all(check.detail.endswith("needs check_store") for check in result.checks)


def test_nothing_escapes() -> None:
    class Broken:
        def __getattr__(self, name: str) -> Any:
            raise RuntimeError("SYNTHETIC")

    def broken(_: object) -> None:
        raise OSError("SYNTHETIC")

    anything: Any = Broken()
    result = check_store(anything)
    assert len(names(result, "fail")) == 9 and len(names(result, "skipped")) == 4
    result = check_store(faulty_stores.Good(), add_nonce=broken, set_time=broken)
    assert names(result, "fail") == IDS[-4:]


def test_every_key_names_itself_synthetic_and_fits_step_5() -> None:
    seen: list[Any] = []

    class Spy(faulty_stores.Good):
        def commit(self, **given: Any) -> Any:
            seen.append(given)
            return super().commit(**given)

    store = Spy()
    assert not names(check_store(store, add_nonce=store.add_nonce, set_time=store.set_time), "fail")
    for given in seen:
        recipient, _, _, _, jti = given["replay_key"]
        assert recipient.startswith("SYNTHETIC-") and 1 <= len(jti.encode()) <= 128
        assert given["nonce"] is None or given["nonce"].startswith("SYNTHETIC-")
