"""Preview orchestrator: parse → resolve → allowlist → fetch → detect →
metadata → store.

The fetcher is injected. In prod the FastAPI route passes an
HTTP-backed callable; tests pass a dict-backed fake.

Preview NEVER commits an Artifact row. The caller inspects the
`RegistryPreview`, confirms with the user, and posts `/artifacts/commit`
with the `scratch_token` (ticket 47-02 route layer). Expired tokens are
collected by a janitor call to `ScratchStore.purge_expired`.
"""

from __future__ import annotations

import hashlib
import json as _json
from dataclasses import dataclass
from typing import Callable, Iterable, Mapping

from shared.definitions.artifacts import ArtifactKind, BINARY_MAX_BYTES
from shared.services.artifact_ingest.base import IngestedBlob
from shared.services.artifact_ingest.package_detect import PackageAwareDetector
from shared.services.package_registry.allowlist import is_allowed
from shared.services.package_registry.metadata import (
    PackageMetadata,
    extract_docker_metadata,
    extract_npm_metadata,
    extract_pypi_sdist_metadata,
    extract_pypi_wheel_metadata,
)
from shared.services.package_registry.purl import parse_purl
from shared.services.package_registry.resolve import (
    DownloadPlan,
    PlanKind,
    host_of,
    resolve_coord,
)
from shared.definitions.retention import MEDIA_ROOT
from shared.services.package_registry.scratch import ScratchStore, ScratchToken


# On-disk home for registry preview scratch blobs. Shared by the API
# route that writes them (api/app/api/v1/artifacts.py) and the celery
# task that purges them (worker/app/tasks/artifact.py). One path, one
# source of truth.
PREVIEW_SCRATCH_ROOT = MEDIA_ROOT / "registry_scratch"


class AllowlistViolation(ValueError):
    """Operator-facing: the resolved registry host isn't on the allowlist."""


class KindMismatch(ValueError):
    """Operator-facing: PURL type says X but detector found Y."""


class SkopeoRequired(ValueError):
    """Operator-facing: coord resolves to a docker image; the preview path
    for docker shells out to `skopeo` which isn't available in this build."""


class PypiIndexError(ValueError):
    """Operator-facing: the pypi JSON index didn't carry a wheel/sdist URL."""


# Maps the PURL type to the ArtifactKind the detector must return.
_COORD_TO_KIND: Mapping[str, ArtifactKind] = {
    "npm": ArtifactKind.NPM_PACKAGE,
    "pypi": ArtifactKind.PYPI_PACKAGE,
    "docker": ArtifactKind.DOCKER_IMAGE,
}


Fetcher = Callable[[str, int], bytes]
"""(url, max_bytes) -> payload bytes. Raises on 4xx/5xx/oversize."""


@dataclass(frozen=True, slots=True)
class RegistryPreview:
    coord: str
    resolved_url: str
    sha256: str
    size_bytes: int
    kind: ArtifactKind
    declared_version: str
    license: str
    dependencies: tuple[str, ...]
    scratch_token: str
    extras: Mapping[str, str]


class PreviewService:
    def __init__(
        self,
        store: ScratchStore,
        fetcher: Fetcher,
        allowlist: Iterable[str],
        max_bytes: int = BINARY_MAX_BYTES,
    ) -> None:
        self._store = store
        self._fetcher = fetcher
        self._allowlist = tuple(allowlist)
        self._max_bytes = max_bytes
        self._detector = PackageAwareDetector()

    def preview(self, coord_str: str) -> RegistryPreview:
        coord = parse_purl(coord_str)
        plan = resolve_coord(coord)

        if not is_allowed(plan.host, self._allowlist):
            raise AllowlistViolation(f"registry not allowed: {plan.host}")

        existing = self._store.reserve(coord_str)
        if existing.path.exists() and existing.path.stat().st_size > 0:
            payload = existing.path.read_bytes()
            resolved_url = plan.url
        else:
            payload = self._fetch(plan)
            self._store.write(existing, payload)
            resolved_url = plan.url

        detected_kind = self._detect(existing)
        expected_kind = _COORD_TO_KIND[coord.type]
        if detected_kind != expected_kind:
            # Drop the mismatched blob so a retry of the same coord
            # re-fetches instead of resurrecting the cached mismatch.
            self._store.discard(existing.token)
            raise KindMismatch(
                f"coord {coord.type} expected {expected_kind.value} "
                f"but detected {detected_kind.value}"
            )

        metadata = self._extract_metadata(coord.type, payload)
        sha = hashlib.sha256(payload).hexdigest()
        # Docker carries its version in the coord's digest field, not the
        # image config — propagate so the preview card always has one.
        declared_version = metadata.declared_version or (
            coord.version if coord.type == "docker" else ""
        )

        return RegistryPreview(
            coord=coord_str,
            resolved_url=resolved_url,
            sha256=sha,
            size_bytes=len(payload),
            kind=detected_kind,
            declared_version=declared_version,
            license=metadata.license,
            dependencies=metadata.dependencies,
            scratch_token=existing.token,
            extras=metadata.extras,
        )

    # -------- internals --------

    def _fetch(self, plan: DownloadPlan) -> bytes:
        if plan.kind == PlanKind.URL:
            return self._fetcher(plan.url, self._max_bytes)
        if plan.kind == PlanKind.PYPI_JSON:
            return self._fetch_pypi(plan)
        if plan.kind == PlanKind.SKOPEO:
            return self._fetch_skopeo(plan)
        raise ValueError(f"unknown plan kind: {plan.kind}")  # pragma: no cover

    def _fetch_skopeo(self, plan: DownloadPlan) -> bytes:
        """Delegate to tools.skopeo.client. The adapter's error surface
        maps to the operator-facing exceptions callers already catch:
        missing binary → SkopeoRequired (501), anything else → the
        subprocess raised SkopeoError (bad coord, size cap, timeout)."""
        from tools.skopeo.client import SkopeoError, SkopeoNotInstalled, copy_to_oci

        try:
            return copy_to_oci(plan.url, max_bytes=self._max_bytes)
        except SkopeoNotInstalled as exc:
            raise SkopeoRequired(str(exc)) from exc
        except SkopeoError as exc:
            # Let callers distinguish "skopeo not installed" from
            # "skopeo ran but the image won't resolve". The latter is
            # just a user-facing failure of the preview, same as a
            # 404 on an npm tarball — surface it as KindMismatch-shape
            # text through a generic ValueError.
            raise ValueError(f"docker fetch failed: {exc}") from exc

    def _fetch_pypi(self, plan: DownloadPlan) -> bytes:
        """Two-hop: GET JSON index, pick wheel else sdist, re-check
        allowlist against that host, fetch bytes."""
        index_bytes = self._fetcher(plan.url, self._max_bytes)
        try:
            index = _json.loads(index_bytes)
        except (ValueError, UnicodeDecodeError) as exc:
            raise PypiIndexError(f"pypi JSON index is not valid: {exc}") from exc
        urls = index.get("urls") or []
        if not isinstance(urls, list) or not urls:
            raise PypiIndexError("pypi JSON index has no urls[]")

        chosen = _pick_pypi_asset(urls)
        if not chosen:
            raise PypiIndexError("no wheel or sdist entry in pypi urls[]")

        asset_url = chosen.get("url") or ""
        asset_host = host_of(asset_url)
        if not is_allowed(asset_host, self._allowlist):
            raise AllowlistViolation(f"pypi asset host not allowed: {asset_host}")
        return self._fetcher(asset_url, self._max_bytes)

    def _detect(self, token: ScratchToken) -> ArtifactKind:
        blob = IngestedBlob(
            path=token.path,
            sha256="",
            origin=f"scratch:{token.token}",
            size=token.path.stat().st_size,
        )
        return self._detector.detect(blob).kind

    def claim_scratch(self, token: str) -> ScratchToken | None:
        """Route-layer entry point: resolve a scratch token to its blob
        path for promotion into an Artifact. Returns None for a malformed
        / expired / unknown token. Keeps the store private."""
        return self._store.get(token)

    def purge_expired(self) -> int:
        """Pass-through for the janitor hook."""
        return self._store.purge_expired()

    @staticmethod
    def _extract_metadata(coord_type: str, payload: bytes) -> PackageMetadata:
        if coord_type == "npm":
            return extract_npm_metadata(payload)
        if coord_type == "pypi":
            # Wheel (zip) vs sdist (gzipped tar) distinguished by magic.
            if payload[:4] == b"PK\x03\x04":
                return extract_pypi_wheel_metadata(payload)
            return extract_pypi_sdist_metadata(payload)
        if coord_type == "docker":
            return extract_docker_metadata(payload)
        return PackageMetadata()


def _pick_pypi_asset(urls: list) -> dict | None:
    """Prefer any wheel (`packagetype == bdist_wheel`), fall back to the
    first sdist entry (`sdist`)."""
    for u in urls:
        if isinstance(u, dict) and u.get("packagetype") == "bdist_wheel":
            return u
    for u in urls:
        if isinstance(u, dict) and u.get("packagetype") == "sdist":
            return u
    return None
