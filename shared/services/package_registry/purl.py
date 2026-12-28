"""PURL (package-url) parsing.

Follows the [purl-spec](https://github.com/package-url/purl-spec) subset
needed by 47 launch kinds: `pkg:<type>/<name>@<version>`, with URL-encoded
scope segments (e.g. `%40babel/core` → `@babel/core`).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import unquote


class InvalidPurl(ValueError):
    """Operator-facing: the coord does not parse as a PURL."""


@dataclass(frozen=True, slots=True)
class PackageCoord:
    type: str
    name: str
    version: str
    qualifiers: dict[str, str] = field(default_factory=dict)


def parse_purl(coord: str) -> PackageCoord:
    if not isinstance(coord, str) or not coord.startswith("pkg:"):
        raise InvalidPurl(f"must start with 'pkg:': {coord!r}")

    body = coord[len("pkg:") :]
    if "/" not in body:
        raise InvalidPurl(f"missing name segment: {coord!r}")

    type_part, _, name_version = body.partition("/")
    if not type_part:
        raise InvalidPurl(f"empty type: {coord!r}")

    if "@" not in name_version:
        raise InvalidPurl(f"missing @<version>: {coord!r}")

    name_raw, _, version = name_version.rpartition("@")
    if not name_raw or not version:
        raise InvalidPurl(f"empty name or version: {coord!r}")

    name = unquote(name_raw)
    return PackageCoord(type=type_part.lower(), name=name, version=version)
