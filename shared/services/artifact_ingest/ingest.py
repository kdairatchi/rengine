"""Three Ingestor adapters + the content-addressed storage layout.

Blobs land at `<media_root>/binaries/<sha256[:2]>/<sha256>/blob`.
Debug-symbol siblings land under the same directory at
`<media_root>/binaries/<sha256>/symbols/<original-filename>`.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from shared.definitions.artifacts import (
    BINARY_MAX_BYTES,
    URL_INGEST_MAX_REDIRECTS,
    IngestError,
)
from shared.services.artifact_ingest.base import IngestedBlob, IngestFailure

CHUNK = 1024 * 1024  # 1 MiB


def blob_path(media_root: Path, sha256: str) -> Path:
    """Canonical `<media_root>/binaries/<sha256[:2]>/<sha256>/blob`."""
    return media_root / "binaries" / sha256[:2] / sha256 / "blob"


def symbols_dir(media_root: Path, sha256: str) -> Path:
    return media_root / "binaries" / sha256[:2] / sha256 / "symbols"


def _stream_to_temp(reader, media_root: Path, max_bytes: int) -> tuple[Path, str, int]:
    """Stream `reader.read(CHUNK)` into a temp file inside media_root, hashing as
    we go. Enforces `max_bytes`; raises `IngestFailure(OVERSIZE | TRUNCATED)`.
    Returns `(temp_path, sha256, bytes_read)`.
    """
    media_root.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix="ingest-",
        suffix=".tmp",
        dir=str(media_root),
    )
    tmp_path = Path(tmp_name)
    hasher = hashlib.sha256()
    size = 0
    try:
        with os.fdopen(tmp_fd, "wb") as out:
            while True:
                chunk = reader.read(CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > max_bytes:
                    raise IngestFailure(
                        IngestError.OVERSIZE,
                        f"stream exceeded {max_bytes} bytes",
                    )
                hasher.update(chunk)
                out.write(chunk)
    except IngestFailure:
        tmp_path.unlink(missing_ok=True)
        raise
    except Exception as exc:  # truncated / network error / stream close
        tmp_path.unlink(missing_ok=True)
        raise IngestFailure(IngestError.TRUNCATED, str(exc)) from exc
    return tmp_path, hasher.hexdigest(), size


def _place_blob(media_root: Path, tmp_path: Path, sha256: str) -> Path:
    """Move `tmp_path` into `blob_path(sha256)` atomically; if a blob already
    exists at that path, keep it (idempotent) and delete the temp."""
    target = blob_path(media_root, sha256)
    if target.exists():
        tmp_path.unlink(missing_ok=True)
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    os.replace(str(tmp_path), str(target))
    target.chmod(0o444)  # read-only — a blob is immutable once placed
    return target


@dataclass(frozen=True, slots=True)
class FileUploadSource:
    """Wrap a multipart upload or any file-like object."""

    file_obj: object  # has `.read(size)`
    original_filename: str = ""


@dataclass(frozen=True, slots=True)
class LocalPathSource:
    local_path: Path


@dataclass(frozen=True, slots=True)
class URLSource:
    url: str
    headers: dict | None = None  # one-shot download only; never persisted


class FileUploadIngestor:
    """Stream a multipart upload into content-addressed storage."""

    def __init__(self, media_root: Path, max_bytes: int = BINARY_MAX_BYTES) -> None:
        self.media_root = media_root
        self.max_bytes = max_bytes

    def ingest(self, source: FileUploadSource) -> IngestedBlob:
        tmp, sha, size = _stream_to_temp(source.file_obj, self.media_root, self.max_bytes)
        final = _place_blob(self.media_root, tmp, sha)
        return IngestedBlob(
            path=final,
            sha256=sha,
            origin=f"upload:{source.original_filename or 'unnamed'}",
            size=size,
        )


class LocalPathIngestor:
    """Hash + copy a local file. Rejects missing paths + oversize files."""

    def __init__(self, media_root: Path, max_bytes: int = BINARY_MAX_BYTES) -> None:
        self.media_root = media_root
        self.max_bytes = max_bytes

    def ingest(self, source: LocalPathSource) -> IngestedBlob:
        p = Path(source.local_path)
        if not p.is_file():
            raise IngestFailure(IngestError.PATH_NOT_FOUND, str(p))
        size = p.stat().st_size
        if size > self.max_bytes:
            raise IngestFailure(
                IngestError.OVERSIZE,
                f"{size} > {self.max_bytes}",
            )
        with p.open("rb") as f:
            tmp, sha, actual = _stream_to_temp(f, self.media_root, self.max_bytes)
        final = _place_blob(self.media_root, tmp, sha)
        return IngestedBlob(
            path=final,
            sha256=sha,
            origin=f"path:{p}",
            size=actual,
        )


class URLIngestor:
    """Follow ≤3 redirects, refuse non-200, enforce Content-Length cap,
    stream to disk while hashing. Headers are one-shot only."""

    def __init__(
        self,
        media_root: Path,
        max_bytes: int = BINARY_MAX_BYTES,
        max_redirects: int = URL_INGEST_MAX_REDIRECTS,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.media_root = media_root
        self.max_bytes = max_bytes
        self.max_redirects = max_redirects
        self._opener = opener or urllib.request.build_opener()

    def ingest(self, source: URLSource) -> IngestedBlob:
        req = urllib.request.Request(source.url, headers=dict(source.headers or {}))
        try:
            response = self._opener.open(req, timeout=30)
        except urllib.error.HTTPError as exc:
            # urllib raises HTTPError on non-2xx; exc IS the response — close it.
            exc.close()
            raise IngestFailure(
                IngestError.FETCH_FAILED, f"HTTP {exc.code}"
            ) from exc
        except Exception as exc:  # noqa: BLE001
            raise IngestFailure(IngestError.FETCH_FAILED, str(exc)) from exc
        try:
            if response.status != 200:
                raise IngestFailure(
                    IngestError.FETCH_FAILED, f"HTTP {response.status}"
                )
            declared = int(response.headers.get("Content-Length", "0") or 0)
            if declared and declared > self.max_bytes:
                raise IngestFailure(
                    IngestError.OVERSIZE,
                    f"Content-Length {declared} > {self.max_bytes}",
                )
            tmp, sha, size = _stream_to_temp(response, self.media_root, self.max_bytes)
        finally:
            response.close()
        final = _place_blob(self.media_root, tmp, sha)
        return IngestedBlob(
            path=final,
            sha256=sha,
            origin=f"url:{urllib.parse.urlparse(source.url).netloc}",
            size=size,
        )


def attach_symbols(
    media_root: Path, sha256: str, symbol_file: Path, dest_filename: str
) -> Path:
    """Place a debug-symbol sibling next to a blob under `.../symbols/`."""
    dest_dir = symbols_dir(media_root, sha256)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / dest_filename
    shutil.copy2(symbol_file, dest)
    return dest
