"""The stores of suite/store-checks.json (rule T11), as changes to this package's own store."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from ascription import OneProcessMemoryStore
from ascription.testing import StoreReport, check_store


class Good:
    """The package's own store, taken apart so that the faulty ones can change one thing."""

    def __init__(self) -> None:
        self.time = 0
        self.inner = OneProcessMemoryStore(now=lambda: self.time)

    def set_time(self, seconds: int) -> None:
        self.time = seconds

    def add_nonce(self, nonce: str) -> None:
        self.inner.add_nonce(nonce)

    def nonce_is_live(self, nonce: str) -> bool:
        return self.inner.nonce_is_live(nonce)

    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        return self.inner.commit(replay_key=replay_key, keep_until=keep_until, nonce=nonce)


class ChangesKey(Good):
    def __init__(self, change: Callable[[Any], Any]) -> None:
        super().__init__()
        self.change = change

    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        return super().commit(
            replay_key=self.change(replay_key), keep_until=keep_until, nonce=nonce
        )


class ReadsThenWrites(Good):
    def __init__(self) -> None:
        super().__init__()
        self.lock = threading.Lock()
        self.reads = 0
        self.keys: set[Any] = set()

    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        with self.lock:
            wins = replay_key not in self.keys and (nonce is None or self.nonce_is_live(nonce))
            self.reads += 1
        seen = -1
        while seen != self.reads:  # until no other commit has read for a while
            seen = self.reads
            time.sleep(0.02)
        if not wins:
            return "present"
        with self.lock:
            self.keys.add(replay_key)
            if nonce is not None:
                self.inner._nonces.discard(nonce)
        return "committed"


class RecordsBeforeTheNonce(Good):
    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        with self.inner._lock:
            if replay_key in self.inner._keys:
                return "present"
            self.inner._keys[replay_key] = keep_until
            if nonce is not None and nonce not in self.inner._nonces:
                return "present"
            self.inner._nonces.discard(nonce or "")
            return "committed"


class ReplayConsumesTheNonce(Good):
    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        with self.inner._lock:
            if nonce is not None:
                if nonce not in self.inner._nonces:
                    return "present"
                self.inner._nonces.remove(nonce)
            if replay_key in self.inner._keys:
                return "present"
            self.inner._keys[replay_key] = keep_until
            return "committed"


class ForgetsEarly(Good):
    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        with self.inner._lock:
            for key, until in list(self.inner._keys.items()):
                if self.time >= until - 50:
                    del self.inner._keys[key]
        return super().commit(replay_key=replay_key, keep_until=keep_until, nonce=nonce)


class AnswersTrueAndFalse(Good):
    def commit(self, *, replay_key: Any, keep_until: int, nonce: str | None) -> Any:
        answer = super().commit(replay_key=replay_key, keep_until=keep_until, nonce=nonce)
        return answer == "committed"


STORES: dict[str, Callable[[], Good]] = {
    "good": Good,
    "good-without-helpers": Good,
    "joins-with-a-colon": lambda: ChangesKey(":".join),
    "lowercases": lambda: ChangesKey(lambda key: tuple(part.lower() for part in key)),
    "keeps-64-characters": lambda: ChangesKey(lambda key: tuple(part[:64] for part in key)),
    "reads-then-writes": ReadsThenWrites,
    "records-before-the-nonce": RecordsBeforeTheNonce,
    "replay-consumes-the-nonce": ReplayConsumesTheNonce,
    "forgets-early": ForgetsEarly,
    "answers-true-and-false": AnswersTrueAndFalse,
    "ignores-the-provider": lambda: ChangesKey(lambda key: (key[0], *key[2:])),
    "ignores-the-type": lambda: ChangesKey(lambda key: (*key[:2], *key[3:])),
    "joins-the-last-two-with-a-colon": lambda: ChangesKey(
        lambda key: (*key[:3], ":".join(key[3:]))
    ),
}


def report(name: str) -> StoreReport:
    store = STORES[name]()
    if name == "good-without-helpers":
        return check_store(store)
    return check_store(store, add_nonce=store.add_nonce, set_time=store.set_time)


def names(result: StoreReport, outcome: str) -> list[str]:
    return [check.id for check in result.checks if check.outcome == outcome]


def row(result: StoreReport) -> dict[str, list[str]]:
    return {"failed": names(result, "fail"), "skipped": names(result, "skipped")}


def rows() -> dict[str, dict[str, list[str]]]:
    return {name: row(report(name)) for name in STORES}
