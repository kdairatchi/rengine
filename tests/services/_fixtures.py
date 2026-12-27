"""Shared fixtures for artifact service + router tests.

Keeps the `MinimalTarget` SQLModel in one place so both test modules can
import it without redefining a `targets` table (which SQLModel's registry
refuses).
"""

from __future__ import annotations

import importlib.util
import logging
import sys
import types
import uuid
from pathlib import Path


_HERE = Path(__file__).resolve().parents[2]


def _load(fq: str, path: Path) -> types.ModuleType:
    if fq in sys.modules:
        return sys.modules[fq]
    parts = fq.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[:i])
        if parent not in sys.modules:
            pkg = types.ModuleType(parent)
            pkg.__path__ = [str(_HERE / Path(*parts[:i]))]
            sys.modules[parent] = pkg
    spec = importlib.util.spec_from_file_location(fq, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[fq] = mod
    spec.loader.exec_module(mod)
    return mod


def bootstrap() -> None:
    """Load every module an artifact test needs — idempotent."""
    sys.modules.setdefault("shared", types.ModuleType("shared"))
    if "shared.logging" not in sys.modules:
        log = types.ModuleType("shared.logging")
        log.get_logger = lambda n: logging.getLogger(n)
        sys.modules["shared.logging"] = log

    _load("shared.utils.datetime", _HERE / "shared/utils/datetime.py")
    _load("shared.definitions.artifacts", _HERE / "shared/definitions/artifacts.py")
    _base = _load(
        "shared.services.artifact_ingest.base",
        _HERE / "shared/services/artifact_ingest/base.py",
    )
    _ingest = _load(
        "shared.services.artifact_ingest.ingest",
        _HERE / "shared/services/artifact_ingest/ingest.py",
    )
    _detect = _load(
        "shared.services.artifact_ingest.detect",
        _HERE / "shared/services/artifact_ingest/detect.py",
    )
    _pkg = sys.modules.setdefault(
        "shared.services.artifact_ingest",
        types.ModuleType("shared.services.artifact_ingest"),
    )
    for sym in (
        "FileUploadIngestor",
        "LocalPathIngestor",
        "URLIngestor",
        "MagicByteDetector",
        "IngestedBlob",
        "IngestFailure",
        "Ingestor",
        "SubtypeDetector",
        "SubtypeResult",
        "ArtifactProvider",
        "blob_path",
    ):
        val = (
            getattr(_ingest, sym, None)
            or getattr(_detect, sym, None)
            or getattr(_base, sym, None)
        )
        if val is not None:
            setattr(_pkg, sym, val)

    _load("shared.models.binary", _HERE / "shared/models/binary.py")
    _load("app.services.artifact", _HERE / "api/app/services/artifact.py")


bootstrap()


from sqlmodel import Field as SQLField  # noqa: E402
from sqlmodel import SQLModel  # noqa: E402


# One definition for both test modules. `targets` is what
# BinaryTargetLink's FK references.
class MinimalTarget(SQLModel, table=True):
    __tablename__ = "targets"
    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    name: str = SQLField(default="", max_length=256)


ELF64_HEADER = b"\x7fELF\x02" + b"\x00" * 60
PE_HEADER = b"MZ\x90\x00" + b"\x00" * 60
MACHO64_HEADER = b"\xfe\xed\xfa\xcf" + b"\x00" * 60
APK_HEADER = b"PK\x03\x04" + b"\x00" * 60


def shared_artifact_modules():
    """Return (ArtifactKind, IngestFailure, ArtifactService, Binary, BinaryTargetLink)."""
    return (
        sys.modules["shared.definitions.artifacts"].ArtifactKind,
        sys.modules["shared.services.artifact_ingest.base"].IngestFailure,
        sys.modules["app.services.artifact"].ArtifactService,
        sys.modules["shared.models.binary"].Binary,
        sys.modules["shared.models.binary"].BinaryTargetLink,
    )
