"""Auto-detector for BinarySource from a blob + Binary metadata."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.models.binary_source import (
    BinarySourceConfidence,
    BinarySourceKind,
    BinarySourceProvider,
)


@dataclass(frozen=True, slots=True)
class DetectedSource:
    kind: BinarySourceKind
    provider: BinarySourceProvider
    url: str
    confidence: BinarySourceConfidence = BinarySourceConfidence.AUTO_DETECTED


# Pattern: github.com/<org>/<repo> in binary strings
_GITHUB_PATH_RE = re.compile(
    rb"github\.com/([A-Za-z0-9][A-Za-z0-9._-]{0,38})/([A-Za-z0-9][A-Za-z0-9._-]{0,99})"
)
# Pattern: gitlab.com/<org>/<repo>
_GITLAB_PATH_RE = re.compile(
    rb"gitlab\.com/([A-Za-z0-9][A-Za-z0-9._-]{0,38})/([A-Za-z0-9][A-Za-z0-9._-]{0,99})"
)
# Go buildinfo header starts with this
_GO_BUILDINFO_SIGNATURE = b"\xff Go buildinf:"
# Go module path in Mod section
_GO_MODULE_RE = re.compile(rb"path\s+([a-zA-Z0-9._/-]+)")
# APK package name pattern (reverse-domain)
_APK_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")


_PROVIDER_FOR_HOST = {
    "github.com": BinarySourceProvider.GITHUB,
    "gitlab.com": BinarySourceProvider.GITLAB,
}


def _github_repo(data: bytes) -> tuple[str, str] | None:
    match = _GITHUB_PATH_RE.search(data)
    if not match:
        return None
    org = match.group(1).decode("ascii", errors="replace")
    repo = match.group(2).decode("ascii", errors="replace")
    # Trim a trailing .git/.zip/.tar suffix
    for suffix in (".git", ".zip", ".tar", ".tar.gz"):
        if repo.endswith(suffix):
            repo = repo[: -len(suffix)]
    return org, repo


def _gitlab_repo(data: bytes) -> tuple[str, str] | None:
    match = _GITLAB_PATH_RE.search(data)
    if not match:
        return None
    return (
        match.group(1).decode("ascii", errors="replace"),
        match.group(2).decode("ascii", errors="replace"),
    )


def detect_elf_sources(blob_bytes: bytes) -> list[DetectedSource]:
    """GitHub/GitLab path in strings → source_repo candidate."""
    out: list[DetectedSource] = []
    gh = _github_repo(blob_bytes)
    if gh:
        out.append(
            DetectedSource(
                kind=BinarySourceKind.SOURCE_REPO,
                provider=BinarySourceProvider.GITHUB,
                url=f"https://github.com/{gh[0]}/{gh[1]}",
            )
        )
    gl = _gitlab_repo(blob_bytes)
    if gl:
        out.append(
            DetectedSource(
                kind=BinarySourceKind.SOURCE_REPO,
                provider=BinarySourceProvider.GITLAB,
                url=f"https://gitlab.com/{gl[0]}/{gl[1]}",
            )
        )
    return out


def detect_pe_sources(blob_bytes: bytes) -> list[DetectedSource]:
    """Same strings-scan approach for PE."""
    return detect_elf_sources(blob_bytes)


def detect_apk_sources(blob_bytes: bytes, package_name: str = "") -> list[DetectedSource]:
    """APK → Play Store + APKMirror URLs from package name."""
    out: list[DetectedSource] = []
    if package_name and _APK_PACKAGE_RE.match(package_name):
        out.append(
            DetectedSource(
                kind=BinarySourceKind.APK_STORE,
                provider=BinarySourceProvider.PLAYSTORE,
                url=f"https://play.google.com/store/apps/details?id={package_name}",
            )
        )
        out.append(
            DetectedSource(
                kind=BinarySourceKind.MIRROR,
                provider=BinarySourceProvider.APKMIRROR,
                url=f"https://www.apkmirror.com/apk/{package_name}/",
            )
        )
    # Also scan DEX/resources for github repo link
    out.extend(detect_elf_sources(blob_bytes))
    return out


def detect_sources(
    kind: ArtifactKind, blob_bytes: bytes, extras: dict | None = None
) -> list[DetectedSource]:
    """Top-level dispatch: pick the right detector by kind."""
    extras = extras or {}
    if kind is ArtifactKind.ELF or kind is ArtifactKind.MACHO:
        return detect_elf_sources(blob_bytes)
    if kind is ArtifactKind.PE:
        return detect_pe_sources(blob_bytes)
    if kind is ArtifactKind.APK:
        return detect_apk_sources(blob_bytes, extras.get("package_name", ""))
    return []
