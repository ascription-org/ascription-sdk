"""DRAFT. Not reviewed by any outside cryptographer. Not for production use.

Test your own replay-and-nonce store (rules S4 to S6).

For a test database only: the checks write entries whose first string starts with `SYNTHETIC-`, and
remove nothing. A store that hangs makes the check hang: run it under your own time limit.
"""

from __future__ import annotations

import inspect
import secrets
import threading
import time
from asyncio import gather
from collections.abc import Awaitable, Callable, Generator, Sequence
from dataclasses import dataclass
from typing import Literal

from ._encoding import b64url_encode
from .store import AsyncStore, Store

type Outcome = Literal["pass", "fail", "skipped"]

LIMITS = (
    "These checks can show a fault. Passing them does not prove that a store is atomic across "
    "processes or machines, or that it keeps its entries after a restart."
)
SEPARATORS = ("", ":", "|", "/", ",", " ", "\n", "\t")
TOGETHER = 32


@dataclass(frozen=True)
class StoreCheck:
    id: str
    outcome: Outcome
    detail: str = ""


@dataclass(frozen=True)
class StoreReport:
    checks: tuple[StoreCheck, ...]
    limits: str = LIMITS


class _Failed(Exception):
    pass


# Recipient, provider, type, agent identifier, `jti` (rule S2).
type _Key = tuple[str, str, str, str, str]


def _key(recipient: str, iss: str, jti: str) -> _Key:
    """The short form of suite/store-checks.json: `p` and `t` stand in the middle."""
    return recipient, "p", "t", iss, jti


# One call, or several to start together. The answer to several is a list, in which a call that
# raised stands as its exception.
@dataclass(frozen=True)
class _Call:
    run: Callable[[], object]
    helper: bool = False  # the caller's own function, not the store


type _Request = _Call | list[_Call]
type _Steps = Generator[_Request, object, None]


class _Checks:
    def __init__(
        self,
        store: object,
        add_nonce: Callable[[str], object] | None,
        set_time: Callable[[int], object] | None,
    ) -> None:
        self._store = store
        self._add_nonce = add_nonce
        self._set_time = set_time
        self._run = f"SYNTHETIC-{b64url_encode(secrets.token_bytes(12))}-"
        self._base = int(time.time())

    def run(self) -> Generator[_Request, object, StoreReport]:
        unset: Exception | None = None
        if self._set_time is not None:
            try:
                yield self._time(self._base)
            except Exception as error:
                unset = error
        results = []
        for name, steps, needs in self._list():
            if any(need is None for need in needs):
                results.append(StoreCheck(name, "skipped", "needs a helper that was not given"))
                continue
            try:
                if unset is not None and needs == (self._set_time,):
                    raise unset
                yield from steps()
            except _Failed as failure:
                results.append(StoreCheck(name, "fail", str(failure)))
            except Exception as error:
                results.append(StoreCheck(name, "fail", f"{type(error).__name__}: {error}"))
            else:
                results.append(StoreCheck(name, "pass"))
        return StoreReport(tuple(results))

    def _list(self) -> list[tuple[str, Callable[[], _Steps], tuple[object, ...]]]:
        nonce, clock = (self._add_nonce,), (self._set_time,)
        return [
            ("store.new-key", self._new_key, ()),
            ("store.same-key", self._same_key, ()),
            ("store.each-part-counts", self._each_part_counts, ()),
            ("store.parts-not-joined", self._parts_not_joined, ()),
            ("store.exact-strings", self._exact_strings, ()),
            ("store.long-strings", self._long_strings, ()),
            ("store.any-jti", self._any_jti, ()),
            ("store.at-once", self._at_once, ()),
            ("store.nonce-unknown", self._nonce_unknown, ()),
            ("store.nonce-consumed", self._nonce_consumed, nonce),
            ("store.replay-leaves-nonce", self._replay_leaves_nonce, nonce),
            ("store.nonce-at-once", self._nonce_at_once, nonce),
            ("store.kept-until", self._kept_until, clock),
        ]

    # --- the calls

    def _commit(
        self, key: _Key, nonce: str | None = None, keep_until: int | None = None
    ) -> _Call:
        written = (self._run + key[0], *key[1:])  # only the first string carries the run's prefix
        until = self._base + 3600 if keep_until is None else keep_until
        given = None if nonce is None else self._run + nonce
        commit: Callable[..., object] = getattr(self._store, "commit")
        return _Call(lambda: commit(replay_key=written, keep_until=until, nonce=given))

    def _expect(
        self, wanted: str, key: _Key, nonce: str | None = None, until: int | None = None
    ) -> _Steps:
        answer = yield self._commit(key, nonce, until)
        if not isinstance(answer, str) or answer != wanted:
            raise _Failed(f'commit answered {answer!r:.60}, expected "{wanted}"')

    def _live(self, nonce: str, wanted: bool) -> _Steps:
        is_live: Callable[..., object] = getattr(self._store, "nonce_is_live")
        answer = yield _Call(lambda: is_live(self._run + nonce))
        if answer is not wanted:
            raise _Failed(f"nonce_is_live answered {answer!r:.60}, expected {wanted}")

    def _add(self, nonce: str) -> _Call:
        add = self._add_nonce
        assert add is not None
        return _Call(lambda: add(self._run + nonce), helper=True)

    def _time(self, seconds: int) -> _Call:
        set_time = self._set_time
        assert set_time is not None
        return _Call(lambda: set_time(seconds), helper=True)

    def _one_of(self, commits: list[_Call]) -> _Steps:
        answers = yield commits
        assert isinstance(answers, list)
        for answer in answers:
            if isinstance(answer, Exception):
                raise answer
            if not isinstance(answer, str) or answer not in ("committed", "present"):
                raise _Failed(f"commit answered {answer!r:.60}")
        if answers.count("committed") != 1:
            raise _Failed(f"{answers.count('committed')} of {len(answers)} commits at once won")

    # --- the checks, in the order of suite/store-checks.json

    def _new_key(self) -> _Steps:
        yield from self._expect("committed", _key("1", "i", "j"))

    def _same_key(self) -> _Steps:
        yield from self._expect("committed", _key("2", "i", "j"))
        yield from self._expect("present", _key("2", "i", "j"))

    def _each_part_counts(self) -> _Steps:
        key = _key("4", "i", "j")
        yield from self._expect("committed", key)
        for changed in (0, 1, 2, 3, 4):
            a, b, c, d, e = (part + "x" * (at == changed) for at, part in enumerate(key))
            yield from self._expect("committed", (a, b, c, d, e))

    def _parts_not_joined(self) -> _Steps:
        for number, s in enumerate(SEPARATORS):
            a, b, c, d, e, f = f"5.{number}.1.a", "b", "c", "d", "e", "f"
            yield from self._expect("committed", (a + s + b, c, d, e, f))
            yield from self._expect("committed", (a, b + s + c, d, e, f))
            a = f"5.{number}.2.a"
            yield from self._expect("committed", (a, b + s + c, d, e, f))
            yield from self._expect("committed", (a, b, c + s + d, e, f))
            a = f"5.{number}.3.a"
            yield from self._expect("committed", (a, b, c + s + d, e, f))
            yield from self._expect("committed", (a, b, c, d + s + e, f))
            a = f"5.{number}.4.a"
            yield from self._expect("committed", (a, b, c, d + s + e, f))
            yield from self._expect("committed", (a, b, c, d, e + s + f))

    def _exact_strings(self) -> _Steps:
        for jti in ("Aa", "aa", "\u00e9", "e\u0301", "s", "s "):
            yield from self._expect("committed", _key("6", "i", jti))

    def _long_strings(self) -> _Steps:
        jti, iss = "j" * 127, "i" * 300
        yield from self._expect("committed", _key("7", "i", jti + "0"))
        yield from self._expect("committed", _key("7", "i", jti + "1"))
        yield from self._expect("present", _key("7", "i", jti + "0"))
        yield from self._expect("committed", _key("7", iss + "0", "j"))
        yield from self._expect("committed", _key("7", iss + "1", "j"))

    def _any_jti(self) -> _Steps:
        for jti in ("a\0b", "\U0001f600" * 32):
            yield from self._expect("committed", _key("8", "i", jti))
            yield from self._expect("present", _key("8", "i", jti))

    def _at_once(self) -> _Steps:
        yield from self._one_of([self._commit(_key("9", "i", "j")) for _ in range(TOGETHER)])

    def _nonce_unknown(self) -> _Steps:
        yield from self._live("10.n", False)
        yield from self._expect("present", _key("10", "i", "j"), "10.n")
        yield from self._expect("committed", _key("10", "i", "j"))

    def _nonce_consumed(self) -> _Steps:
        yield self._add("11.n")
        yield from self._live("11.n", True)
        yield from self._expect("committed", _key("11.a", "i", "j"), "11.n")
        yield from self._live("11.n", False)
        yield from self._expect("present", _key("11.b", "i", "j"), "11.n")
        yield from self._expect("committed", _key("11.b", "i", "j"))

    def _replay_leaves_nonce(self) -> _Steps:
        yield from self._expect("committed", _key("12", "i", "j"))
        yield self._add("12.n")
        yield from self._expect("present", _key("12", "i", "j"), "12.n")
        yield from self._live("12.n", True)

    def _nonce_at_once(self) -> _Steps:
        yield self._add("13.n")
        keys = [f"13.{number}" for number in range(TOGETHER)]
        yield from self._one_of([self._commit(_key(key, "i", "j"), "13.n") for key in keys])

    def _kept_until(self) -> _Steps:
        until = self._base + 100
        yield from self._expect("committed", _key("14", "i", "j"), None, until)
        try:
            yield self._time(self._base + 99)
            yield from self._expect("present", _key("14", "i", "j"), None, until)
        finally:
            yield self._time(self._base)


def _plain(call: _Call) -> object:
    answer = call.run()
    if inspect.isawaitable(answer):
        if inspect.iscoroutine(answer):
            answer.close()
        raise TypeError("an async store or helper needs check_store_async")
    return answer


def _in_threads(calls: Sequence[_Call]) -> list[object]:
    answers: list[object] = [None] * len(calls)
    gate = threading.Barrier(len(calls))

    def work(index: int) -> None:
        gate.wait()
        try:
            answers[index] = _plain(calls[index])
        except Exception as error:
            answers[index] = error

    threads = [threading.Thread(target=work, args=(index,)) for index in range(len(calls))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return answers


async def _awaited(call: _Call) -> object:
    answer = call.run()
    if inspect.isawaitable(answer):
        return await answer
    if not call.helper:
        raise TypeError("a store that is not async needs check_store")
    return answer


def check_store(
    store: Store,
    *,
    add_nonce: Callable[[str], object] | None = None,
    set_time: Callable[[int], object] | None = None,
) -> StoreReport:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    Run the shared checks on your store. A store's fault is in the report, never an exception.

    `add_nonce` makes a nonce live in your store; `set_time` sets the clock your store reads. A
    check that needs one you did not give is "skipped", never "pass". The commits that are started
    together run in 32 threads, so the store must allow calls from several threads. `limits` says
    what a pass does not show. Nor can these checks see whether your store answers "live" only for
    nonces that were issued for acts: that stays your duty.
    """
    steps = _Checks(store, add_nonce, set_time).run()
    try:
        request = next(steps)
        while True:
            try:
                answer = _in_threads(request) if isinstance(request, list) else _plain(request)
            except Exception as error:
                request = steps.throw(error)
            else:
                request = steps.send(answer)
    except StopIteration as done:
        report: StoreReport = done.value
        return report


async def check_store_async(
    store: AsyncStore,
    *,
    add_nonce: Callable[[str], Awaitable[object] | object] | None = None,
    set_time: Callable[[int], Awaitable[object] | object] | None = None,
) -> StoreReport:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    `check_store`, for an `AsyncStore`. The helpers may be plain or async functions. The commits
    that are started together are 32 tasks of one event loop."""
    steps = _Checks(store, add_nonce, set_time).run()
    try:
        request = next(steps)
        while True:
            try:
                if isinstance(request, list):
                    answer: object = list(
                        await gather(*map(_awaited, request), return_exceptions=True)
                    )
                else:
                    answer = await _awaited(request)
            except Exception as error:
                request = steps.throw(error)
            else:
                request = steps.send(answer)
    except StopIteration as done:
        report: StoreReport = done.value
        return report
