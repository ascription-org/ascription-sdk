"""Strict JSON, base64url and identifiers."""

from __future__ import annotations

import pytest

from ascription import _silent
from ascription._encoding import Malformed, b64url_decode, is_digest, read_json, write_json
from ascription._identifiers import is_agent_identifier, is_domain, is_never_fetched, provider_domain


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"{",
        b'{"a":1,}',
        b"{} x",
        b"{}\x00",
        b"\xa0{}",
        b"\x0c{}",
        b"\xef\xbb\xbf{}",
        b"\xff\xfe{\x00}\x00",
        b'"\xed\xa0\x80"',
        b'"\\ud800"',
        b'{"\\udc00":1}',
        b'"a\nb"',
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"01",
        b"1.",
        b".5",
        b"+1",
        "\uff11".encode(),
        b"1e400",
        b"[[-1e400]]",
        b"1" * 400,
        b"1" * 5000,
        b'{"a":1,"a":1}',
        b'{"a":1,"\\u0061":1}',
        b'{"x":[{"a":1,"a":2}]}',
        b"[" * 34 + b"]" * 34,
        b"[" * 33 + b"0" + b"]" * 33,
        b'{"a":' * 33 + b"null" + b"}" * 33,
        b"[" * 100_000,
        b'{"a":' * 100_000,
    ],
)
def test_refused(data: bytes) -> None:
    with pytest.raises(Malformed):
        read_json(data)


@pytest.mark.parametrize(
    ("data", "value"),
    [
        (b" \t\r\n{} \n", {}),
        (b'"\\ud83d\\ude00"', "\U0001f600"),
        (b"9007199254740993", 9007199254740993),
        (b"1.7976931348623158e308", 1.7976931348623157e308),
        (b"1e-400", 0.0),
        (b'"[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[\\"["', "[" * 39 + '"['),
        (b'{"a":{"b":1},"b":{"b":1}}', {"a": {"b": 1}, "b": {"b": 1}}),
    ],
)
def test_read(data: bytes, value: object) -> None:
    assert read_json(data) == value


def test_depth_counts_the_outermost_as_0() -> None:
    read_json(b"[" * 33 + b"]" * 33)
    read_json(b"[" * 32 + b"0" + b"]" * 32)


@pytest.mark.parametrize("text", ["A", "QR", "QUJ", "QQ==", "Q Q", "QQ\n", "+/8", "\u0661Q"])
def test_base64url_refused(text: str) -> None:
    with pytest.raises(Malformed):
        b64url_decode(text)


def test_base64url_read() -> None:
    assert b64url_decode("QQ") == b"A" and b64url_decode("QUI") == b"AB" and b64url_decode("") == b""
    assert is_digest("A" * 43) and not is_digest("A" * 42 + "B") and not is_digest("A" * 44)


def test_write() -> None:
    assert write_json({"b": "é/\u2028", "a": (1, True, None)}) == '{"b":"é/\u2028","a":[1,true,null]}'.encode()
    for value in (float("nan"), float("inf"), 10**400, "\ud800", {1: 2}, {"a": b"x"}, {"a": {1}}):
        with pytest.raises(Malformed):
            write_json(value)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "value",
    [
        "https://chat.example/g",
        "https://chat.example/groups/A-1._~",
        "https://chat.example/g/",
    ],
)
def test_group_identifier(value: str) -> None:
    assert _silent.is_group_identifier(value)


@pytest.mark.parametrize(
    "value",
    [
        "https://chat.example",
        "https://chat.example/",
        "http://chat.example/g",
        "HTTPS://chat.example/g",
        "https://CHAT.example/g",
        "https://chat.example:443/g",
        "https://chat.example:/g",
        "https://chat.example/g?",
        "https://chat.example/g#",
        "https://@chat.example/g",
        "https://u@chat.example/g",
        "https://chat.example\\g",
        "https://chat.example/a b",
        "https://chat.example/g\n",
        "https://chat.example/..",
        "https://chat.example/a/%2e%2E",
        "https://chat.example/a%20b",
        "https://chat.example:8443/g",
        "https://localhost/g",
        "chat.example/g",
        "https://https://chat.example/g",
        "https://chat.example/a/./b",
        "https://chat.example/%zz",
        "https:///g",
    ],
)
def test_not_a_group_identifier(value: str) -> None:
    assert not _silent.is_group_identifier(value)


def test_provider_and_agent_forms() -> None:
    assert provider_domain("https://operator.example") == "operator.example"
    for iss in ("https://a.b\n", "https://a", "https://a.1", "https://a..b", "a.b", "https://a.b:1"):
        assert provider_domain(iss) is None
    assert is_agent_identifier("aauth:a.b+c_d-1@operator.example")
    for bad in ("aauth:@a.b", "aauth:a\n@a.b", "aauth:a@a", "AAUTH:a@a.b", "aauth:a@b@a.b"):
        assert not is_agent_identifier(bad)


def test_a_domain_has_at_most_253_characters() -> None:
    label = "a" * 49 + "."
    assert is_domain(label * 5 + "abc") and not is_domain(label * 5 + "abcd")
    assert provider_domain("https://" + label * 5 + "abcd") is None


def test_n19_only_the_last_label_makes_a_name_one_that_is_never_fetched() -> None:
    for name in ("a.invalid", "a.test", "a.localhost", "test.a.test"):
        assert is_never_fetched(name)
    for name in ("test.example", "a.localhost.example", "a.tests", "a.latest"):
        assert not is_never_fetched(name)


LONGEST = "a" * 63


@pytest.mark.parametrize(
    "value",
    [
        "https://data.example",
        "https://localhost",
        "https://127.0.0.1:8443",
        "https://a--b.example:1",
        "https://data.example:65535",
        f"https://{LONGEST}.example",
    ],
)
def test_sp11_origin(value: str) -> None:
    assert _silent.is_origin(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        "https://",
        "http://data.example",
        "https://data.example/",
        "https://data.example:443",
        "https://data.example:",
        "https://data.example:0",
        "https://data.example:08443",
        "https://data.example:123456",
        "https://data.example:65536",
        "https://data.example:99999",
        "https://Data.example",
        "https://data.example.",
        "https://-a.example",
        "https://a-.example",
        "https://a_b.example",
        "https://u@data.example",
        "https://data.example?",
        "https://data.example\n",
        "https://[::1]",
        f"https://{LONGEST}a.example",
    ],
)
def test_sp11_not_an_origin(value: str) -> None:
    assert not _silent.is_origin(value)
