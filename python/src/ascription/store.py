"""The replay and nonce store (step 7)."""

from __future__ import annotations

import secrets
import threading
from collections.abc import Awaitable
from typing import Literal, Protocol

from ._clock import Clock, system_clock
from ._encoding import b64url_encode
from .errors import AscriptionError

# recipient, provider's domain, type, iss, jti; never joined into one string
type ReplayKey = tuple[str, str, str, str, str]
type CommitAnswer = Literal["committed", "present"]


class Store(Protocol):
    """One store, shared by every instance that accepts for the same recipient."""

    def nonce_is_live(self, nonce: str) -> bool:
        """True if this relying party issued the nonce for acts and it is not consumed. Writes nothing.

        The verifier hands over the value alone. If you also issue nonces for something else, a login
        for example, keep those apart: such a value is never live here."""

    def commit(
        self, *, replay_key: ReplayKey, keep_until: int, nonce: str | None
    ) -> CommitAnswer:
        """In one atomic step: record the key and consume the nonce, and answer "committed".

        If the key is present, or the nonce is not live, change nothing and answer "present".
        Keep the key at least until `keep_until` (seconds since the epoch) has passed.
        """


class AsyncStore(Protocol):
    def nonce_is_live(self, nonce: str) -> Awaitable[bool]: ...

    def commit(
        self, *, replay_key: ReplayKey, keep_until: int, nonce: str | None
    ) -> Awaitable[CommitAnswer]: ...


class OneProcessMemoryStore:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    For tests and single-process use only: another process does not see what this one accepted,
    and a restart forgets everything, so an act could be accepted twice."""

    def __init__(self, *, now: Clock | None = None) -> None:
        if now is not None and not callable(now):
            raise AscriptionError("config.options", "now must be a function")
        self._now = system_clock if now is None else now
        self._lock = threading.Lock()
        self._keys: dict[ReplayKey, int] = {}
        self._nonces: set[str] = set()

    def issue_nonce(self) -> str:
        """A new live nonce, from 128 random bits. Issue it for acts and for nothing else."""
        nonce = b64url_encode(secrets.token_bytes(16))
        self.add_nonce(nonce)
        return nonce

    def add_nonce(self, nonce: str) -> None:
        """Make a nonce of your own live. Add only nonces issued for acts."""
        with self._lock:
            self._nonces.add(nonce)

    def nonce_is_live(self, nonce: str) -> bool:
        with self._lock:
            return nonce in self._nonces

    def commit(
        self, *, replay_key: ReplayKey, keep_until: int, nonce: str | None
    ) -> CommitAnswer:
        with self._lock:
            now = self._now()
            for old in [k for k, until in self._keys.items() if until < now]:
                del self._keys[old]
            if replay_key in self._keys or (nonce is not None and nonce not in self._nonces):
                return "present"
            self._keys[replay_key] = keep_until
            if nonce is not None:
                self._nonces.remove(nonce)
            return "committed"
