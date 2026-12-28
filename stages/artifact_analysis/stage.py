"""The `artifact_analysis` stage — dispatches providers against each `Binary`
linked to the current target.

Iterates the active providers, calls `.supports(kind)` on each, collects
`ArtifactFinding` results. On every analysis the stage also auto-detects
`BinarySource` candidates (ticket 33 — GitHub repo from strings scan,
APK Store URLs from manifest package name, etc.) so that findings on
this binary can render source-link chips in the UI.

Persistence + stage-pipeline wiring happens through reNgine's standard
stage runner.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    ArtifactProvider,
    IngestedBlob,
)
from shared.services.binary_sources import DetectedSource, detect_sources


@dataclass(frozen=True, slots=True)
class ProviderRun:
    """One provider's output for one blob."""

    capability_name: str
    findings: tuple[ArtifactFinding, ...]
    error: str = ""


@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """Full analysis for one blob."""

    sha256: str
    kind: ArtifactKind
    runs: tuple[ProviderRun, ...]
    detected_sources: tuple[DetectedSource, ...] = ()

    @property
    def findings(self) -> tuple[ArtifactFinding, ...]:
        return tuple(f for r in self.runs for f in r.findings)

    @property
    def any_provider_errored(self) -> bool:
        return any(r.error for r in self.runs)


# Cap the number of bytes the source auto-detector reads from a blob.
# Reads are held in memory; detect_sources is a regex pass so the cost is
# linear. 50 MiB is enough to catch strings in anything short of full
# installers; installers go through 12b's unpacker instead.
_SOURCE_DETECT_MAX_BYTES = 50 * 1024 * 1024


def _read_blob_for_detection(blob: IngestedBlob) -> bytes | None:
    """Read up to the detector cap. Returns None on IO error."""
    try:
        with Path(blob.path).open("rb") as f:
            return f.read(_SOURCE_DETECT_MAX_BYTES)
    except OSError:
        return None


def analyze_blob(
    blob: IngestedBlob,
    kind: ArtifactKind,
    providers: Iterable[ArtifactProvider],
    scan_ctx: object | None = None,
    extras: dict[str, Any] | None = None,
) -> AnalysisResult:
    """Run every provider that `.supports(kind)` and collect results.

    Provider errors are captured per-run, not raised — one failing
    provider must not sink the whole stage. Also runs the source
    auto-detector against the blob so findings surface source/release
    chips without a second disk read.

    `extras` carries kind-specific context the source detector needs,
    e.g. APK's manifest `package_name`.
    """
    runs: list[ProviderRun] = []
    for provider in providers:
        if not provider.supports(kind):
            continue
        try:
            findings = tuple(provider.run(blob, scan_ctx))
            runs.append(
                ProviderRun(
                    capability_name=provider.capability_name,
                    findings=findings,
                )
            )
        except Exception as exc:  # noqa: BLE001
            runs.append(
                ProviderRun(
                    capability_name=provider.capability_name,
                    findings=(),
                    error=f"{type(exc).__name__}: {exc}",
                )
            )

    detected_sources: tuple[DetectedSource, ...] = ()
    if runs:  # only if any provider applied — don't scan kinds nobody handled
        blob_bytes = _read_blob_for_detection(blob)
        if blob_bytes is not None:
            detected_sources = tuple(
                detect_sources(kind, blob_bytes, extras=extras or {})
            )

    return AnalysisResult(
        sha256=blob.sha256,
        kind=kind,
        runs=tuple(runs),
        detected_sources=detected_sources,
    )
