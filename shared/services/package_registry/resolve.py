"""Resolve a `PackageCoord` to a `DownloadPlan`.

Supported launch types only — npm, pypi, docker. Others raise so 47-02's
preview endpoint can return a clean 400 instead of silently fetching a
host we didn't audit.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlparse

from shared.services.package_registry.purl import PackageCoord


class UnsupportedCoordType(ValueError):
    """Operator-facing: this PURL type is not in the launch set."""


class PlanKind(StrEnum):
    URL = "url"
    """A direct GET to `plan.url` returns the artifact body."""

    PYPI_JSON = "pypi_json"
    """A GET to `plan.url` returns the pypi JSON index; caller picks a
    wheel or sdist URL from `urls[]` and fetches it as a second hop."""

    SKOPEO = "skopeo"
    """`plan.url` is a `docker://...` ref; caller shells `skopeo copy` to
    an OCI tarball. Separated because docker image fetch is not an HTTP
    GET to a single URL."""


@dataclass(frozen=True, slots=True)
class DownloadPlan:
    kind: PlanKind
    url: str
    host: str
    """Canonical host used for the allowlist check. For skopeo plans this
    is the registry host (e.g. `registry-1.docker.io`), not the literal
    ref."""


_DOCKER_DEFAULT_REGISTRY = "registry-1.docker.io"


def resolve_coord(coord: PackageCoord) -> DownloadPlan:
    if coord.type == "npm":
        return _resolve_npm(coord)
    if coord.type == "pypi":
        return _resolve_pypi(coord)
    if coord.type == "docker":
        return _resolve_docker(coord)
    raise UnsupportedCoordType(
        f"coord type not supported in this build: {coord.type!r}"
    )


def _resolve_npm(coord: PackageCoord) -> DownloadPlan:
    # Scoped packages keep the slash in the registry path, but the tarball
    # basename is the un-scoped last segment.
    name_parts = coord.name.rsplit("/", 1)
    tarball_name = name_parts[-1]
    url = (
        f"https://registry.npmjs.org/{coord.name}"
        f"/-/{tarball_name}-{coord.version}.tgz"
    )
    return DownloadPlan(kind=PlanKind.URL, url=url, host="registry.npmjs.org")


def _resolve_pypi(coord: PackageCoord) -> DownloadPlan:
    url = f"https://pypi.org/pypi/{coord.name}/{coord.version}/json"
    return DownloadPlan(kind=PlanKind.PYPI_JSON, url=url, host="pypi.org")


def _resolve_docker(coord: PackageCoord) -> DownloadPlan:
    # coord.name may be `library/nginx` or `<registry>/ns/img`; without a
    # dotted first segment we treat it as a docker.io path.
    first = coord.name.split("/", 1)[0]
    host = first if "." in first else _DOCKER_DEFAULT_REGISTRY
    url = f"docker://{coord.name}@{coord.version}"
    return DownloadPlan(kind=PlanKind.SKOPEO, url=url, host=host)


def host_of(url: str) -> str:
    """Helper for callers that need to verify a second-hop URL (e.g. the
    `files.pythonhosted.org` link inside a pypi JSON payload) against the
    allowlist."""
    return urlparse(url).hostname or ""
