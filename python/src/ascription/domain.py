"""DRAFT. Not reviewed by any outside cryptographer. Not for production use.

For the holder of an ascription domain: write the file that names its providers (N19, rule O7).

Separate on purpose: a firm on a rented platform holds no provider key and needs no provider code.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import NamedTuple, NotRequired, TypedDict

from . import _names
from ._encoding import Json, write_json
from ._identifiers import is_domain
from .errors import AscriptionError


class AscriptionFileEntry(TypedDict):
    type: str
    """`TYPE_AAUTH`, the one identity type there is (A.5)."""
    provider: NotRequired[str]
    """The provider's bare domain. Leave it out if the ascription domain is its own provider."""


class AscriptionFile(NamedTuple):
    file: str


def make_ascription_file(*, domain: str, types: Sequence[AscriptionFileEntry]) -> AscriptionFile:
    """DRAFT. Not reviewed by any outside cryptographer. Not for production use.

    The text an ascription domain serves at `https://<domain>/.well-known/ascription.json`.

    It says which providers may vouch for agents that speak in the domain's name. Entries are
    alternatives; an empty list accepts none. This writes no file and opens no connection.

    The file is hosted and unsigned: whoever can write it can name a provider of their own, and so
    speak in the domain's name with their own keys. It is as critical as a key file (S 6). It trusts a
    named provider completely, for every agent that provider marks with this domain. A relying party
    that holds an ascription pin never reads it. No part of this package reads it.
    """
    if not is_domain(domain):
        raise AscriptionError("input.domain", "not a domain name in its exact form (A.3)")
    if isinstance(types, str | bytes) or not isinstance(types, Sequence):
        raise AscriptionError("input.types", "types must be a list of entries")
    text = write_json({_names.DOMAIN: domain, _names.TYPES: [_entry(given) for given in types]})
    return AscriptionFile(text.decode("utf-8"))


def _entry(given: object) -> dict[str, Json]:
    if not isinstance(given, Mapping) or not given.keys() <= {_names.TYPE, _names.PROVIDER}:
        raise AscriptionError("input.types", "an entry has a type, a provider or not, and no more")
    if given.get(_names.TYPE) != _names.TYPE_AAUTH:
        raise AscriptionError("input.types", "an entry names a type of A.5")
    entry: dict[str, Json] = {_names.TYPE: _names.TYPE_AAUTH}
    if _names.PROVIDER in given:
        provider = given[_names.PROVIDER]
        if not is_domain(provider):
            raise AscriptionError("input.types", "a provider is a bare domain name (A.3)")
        entry[_names.PROVIDER] = provider
    return entry
