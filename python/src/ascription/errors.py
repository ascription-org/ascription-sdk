"""The one exception this package raises for wrong use. A bad bundle is a result, not an exception."""

from __future__ import annotations


class AscriptionError(ValueError):
    """Bad configuration, a bad key, or input that must not be signed."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
