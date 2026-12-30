"""Strict base64url and strict JSON (S A.2)."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import NoReturn

from . import _silent

type Json = None | bool | int | float | str | Sequence[Json] | Mapping[str, Json]

_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_BASE64URL = re.compile(r"[A-Za-z0-9_-]*")
_SURROGATE = re.compile(r"[\ud800-\udfff]")


class Malformed(Exception):
    """Input that the strict readers refuse. Never leaves the package."""


class NotUtf8(Malformed):
    pass


class NotAnObject(Malformed):
    pass


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    remainder = len(text) % 4
    if _BASE64URL.fullmatch(text) is None or remainder == 1:
        raise Malformed("base64url")
    if _silent.REFUSE_UNUSED_BITS and remainder:
        unused = 0b1111 if remainder == 2 else 0b11
        if _ALPHABET.index(text[-1]) & unused:
            raise Malformed("base64url unused bits")
    return base64.urlsafe_b64decode(text + "=" * (-remainder % 4))


def sha256_b64url(data: bytes) -> str:
    return b64url_encode(hashlib.sha256(data).digest())


def is_digest(text: str) -> bool:
    try:
        return len(text) == 43 and len(b64url_decode(text)) == 32
    except Malformed:
        return False


def _finite(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise Malformed("number out of range")
    return value


def _integer(text: str) -> int:
    _finite(text)  # also keeps int() far below its digit limit
    return int(text)


def _constant(text: str) -> NoReturn:
    raise Malformed("not a JSON number")


class _Object(dict[str, Json]):
    duplicated = False


def _object(pairs: list[tuple[str, Json]]) -> _Object:
    result = _Object(pairs)
    result.duplicated = len(result) != len(pairs)
    if result.duplicated and _silent.DUPLICATES_AT_EVERY_DEPTH:
        raise Malformed("duplicate member name")
    return result


_DECODER = json.JSONDecoder(
    object_pairs_hook=_object, parse_int=_integer, parse_float=_finite, parse_constant=_constant
)


def _check_depth(text: str) -> None:
    """Refuse deep nesting before the recursive parser sees it. `check_json` counts exactly."""
    depth = _silent.OUTERMOST_DEPTH - 1
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > _silent.MAX_DEPTH:
                raise Malformed("nested too deeply")
        elif char in "]}":
            depth -= 1


def read_json(data: bytes) -> Json:
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise NotUtf8("not UTF-8") from None
    if text.startswith("\ufeff"):
        if _silent.REFUSE_BYTE_ORDER_MARK:
            raise Malformed("byte order mark")
        text = text[1:]
    _check_depth(text)
    start = len(text) - len(text.lstrip(" \t\r\n"))
    try:
        value, end = _DECODER.raw_decode(text, start)
    except (json.JSONDecodeError, RecursionError):
        raise Malformed("not JSON") from None
    if text[end:].strip(" \t\r\n"):
        raise Malformed("text after the JSON value")
    if isinstance(value, _Object) and value.duplicated:
        raise Malformed("duplicate member name")
    check_json(value)
    return value  # type: ignore[no-any-return]


def read_object(data: bytes) -> dict[str, Json]:
    value = read_json(data)
    if not isinstance(value, dict):
        raise NotAnObject("not an object")
    return value


def check_json(value: object, depth: int = _silent.OUTERMOST_DEPTH) -> None:
    """Refuse what is not JSON data, or JSON data this package would not read back."""
    if depth > _silent.MAX_DEPTH:
        raise Malformed("nested too deeply")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if _SURROGATE.search(value):
            raise Malformed("unpaired surrogate")
        return
    if isinstance(value, int | float):
        try:
            finite = math.isfinite(float(value))
        except OverflowError:
            finite = False
        if not finite:
            raise Malformed("number out of range")
        return
    if not isinstance(value, Mapping | list | tuple):
        raise Malformed("not JSON data")
    if isinstance(value, Mapping):
        for name, member in value.items():
            if not isinstance(name, str):
                raise Malformed("member name is not a string")
            check_json(name)
            check_json(member, depth + 1)
    else:
        for item in value:
            check_json(item, depth + 1)


def write_json(value: Json) -> bytes:
    """Compact UTF-8 JSON, members in the order given. Refuses what `check_json` refuses."""
    check_json(value)
    return json.dumps(
        thaw(value), ensure_ascii=False, allow_nan=False, separators=(",", ":")
    ).encode("utf-8")


def freeze(value: Json) -> Json:
    """A read-only copy."""
    if isinstance(value, Mapping):
        return MappingProxyType({name: freeze(member) for name, member in value.items()})
    if isinstance(value, list | tuple):
        return tuple(freeze(item) for item in value)
    return value


def freeze_object(value: Mapping[str, Json]) -> Mapping[str, Json]:
    return MappingProxyType({name: freeze(member) for name, member in value.items()})


def thaw(value: Json) -> Json:
    if isinstance(value, Mapping):
        return {name: thaw(member) for name, member in value.items()}
    if isinstance(value, list | tuple):
        return [thaw(item) for item in value]
    return value
