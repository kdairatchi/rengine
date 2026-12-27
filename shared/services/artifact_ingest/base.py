"""The three seams: Ingestor, SubtypeDetector, ArtifactProvider.

No side-effects at import time. Adapters live in sibling modules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from shared.definitions.artifacts import ArtifactKind, IngestError


@dataclass(frozen=True, slots=True)
class IngestedBlob:
    """The transport-level result of `Ingestor.ingest(source)`.

    Metadata lives on `Binary`; this object is the hand-off from the
    raw-input adapter to the storage layer.
    """

    path: Path
    sha256: str
    origin: str  # URL, local-path string, or "upload:<original-filename>"
    size: int
    declared_hint: str = ""  # what the caller claimed the kind was (optional)


@dataclass(frozen=True, slots=True)
class SubtypeResult:
    kind: ArtifactKind
    arch: str = ""
    confidence: float = 1.0
    reasons: tuple[str, ...] = ()


class IngestFailure(Exception):
    """Operator-facing ingest failure. Carries an `IngestError` code."""

    def __init__(self, code: IngestError, detail: str = "") -> None:
        super().__init__(f"{code.value}: {detail}" if detail else code.value)
        self.code = code
        self.detail = detail


@runtime_checkable
class Ingestor(Protocol):
    """One adapter per input source: file upload, local path, URL."""

    def ingest(self, source: object) -> IngestedBlob: ...


@runtime_checkable
class SubtypeDetector(Protocol):
    """One adapter at a time. Default stub = `MagicByteDetector`."""

    def detect(self, blob: IngestedBlob) -> SubtypeResult: ...


@dataclass(frozen=True, slots=True)
class ArtifactFinding:
    """What an `ArtifactProvider.run` yields. The `Vulnerability` row is
    assembled downstream from this + the owning `Binary` row."""

    template_id: str
    severity: str  # one of shared.definitions.vulnerabilities.Severity values
    matched_at: str  # e.g. "elf://<sha256>/.text+0x1234"
    cwe_ids: tuple[str, ...] = ()
    cve_ids: tuple[str, ...] = ()
    description: str = ""
    evidence: dict = field(default_factory=dict)


@runtime_checkable
class ArtifactProvider(Protocol):
    """One capability from the catalog keyed to the kinds it handles.

    Adapters register themselves via the capability registry (ticket 11).
    """

    capability_name: str

    def supports(self, kind: ArtifactKind) -> bool: ...

    def run(self, blob: IngestedBlob, scan_ctx: object) -> list[ArtifactFinding]: ...
