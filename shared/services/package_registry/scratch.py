"""Scratch store for preview-first ingest.

Keyed on sha256(coord), so a second preview of the same coord within TTL
reuses the already-fetched blob instead of hitting the registry again.

The store is deliberately filesystem-backed, not in-memory, so an API
worker restart doesn't lose outstanding previews; TTL is enforced on
read, not by a background thread.
"""

from __future__ import annotations

import json
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

TOKEN_BYTES = 24
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{1,128}$")


def _is_valid_token(token: str) -> bool:
    """A scratch token is the url-safe base64 string minted by
    `secrets.token_urlsafe`. Reject anything else — a hostile caller
    can't drive the store to read a path outside `root`."""
    return bool(_TOKEN_RE.match(token))


@dataclass(frozen=True, slots=True)
class ScratchToken:
    token: str
    coord: str
    path: Path
    created_at: float


class ScratchStore:
    """Filesystem-backed scratch cache for preview-first ingest.

    Layout under `root`:
        <token>.meta.json   — {token, coord, created_at, blob_name}
        <token>/<blob>      — the fetched archive bytes
    """

    def __init__(
        self,
        root: Path,
        ttl_seconds: int = 15 * 60,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.root = Path(root)
        self.ttl_seconds = ttl_seconds
        self._now = now
        self.root.mkdir(parents=True, exist_ok=True)

    def reserve(self, coord: str) -> ScratchToken:
        """Return an existing non-expired token for `coord`, else mint a
        new one."""
        existing = self._find_live_by_coord(coord)
        if existing is not None:
            return existing

        token = secrets.token_urlsafe(TOKEN_BYTES)
        blob_dir = self.root / token
        blob_dir.mkdir(parents=True, exist_ok=False)
        path = blob_dir / "blob"
        created_at = self._now()
        meta = {
            "token": token,
            "coord": coord,
            "created_at": created_at,
            "blob": "blob",
        }
        (self.root / f"{token}.meta.json").write_text(json.dumps(meta))
        return ScratchToken(
            token=token, coord=coord, path=path, created_at=created_at
        )

    def write(self, token: ScratchToken, payload: bytes) -> None:
        token.path.write_bytes(payload)

    def get(self, token: str) -> ScratchToken | None:
        """Return a live token, or None if expired / missing / malformed."""
        if not _is_valid_token(token):
            return None
        return self._load(token)

    def discard(self, token: str) -> None:
        """Permanently remove a token + its blob. Used when a preview's
        detected kind doesn't match the coord: we don't want a second
        preview to resurrect the mismatched cache."""
        if not _is_valid_token(token):
            return
        import shutil

        blob_dir = self.root / token
        if blob_dir.exists():
            shutil.rmtree(blob_dir, ignore_errors=True)
        (self.root / f"{token}.meta.json").unlink(missing_ok=True)

    def _load(self, token: str) -> ScratchToken | None:
        meta_path = self.root / f"{token}.meta.json"
        if not meta_path.exists():
            return None
        try:
            meta = json.loads(meta_path.read_text())
        except (OSError, json.JSONDecodeError):
            return None
        created_at = float(meta.get("created_at", 0))
        if self._now() - created_at > self.ttl_seconds:
            return None
        return ScratchToken(
            token=token,
            coord=str(meta.get("coord", "")),
            path=self.root / token / str(meta.get("blob", "blob")),
            created_at=created_at,
        )

    def purge_expired(self) -> int:
        """Delete every expired token + its blob. Returns count removed."""
        import shutil

        removed = 0
        cutoff = self._now() - self.ttl_seconds
        for meta_path in self.root.glob("*.meta.json"):
            try:
                meta = json.loads(meta_path.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            if float(meta.get("created_at", 0)) >= cutoff:
                continue
            token = str(meta.get("token") or "")
            if not token:
                continue
            blob_dir = self.root / token
            if blob_dir.exists():
                shutil.rmtree(blob_dir, ignore_errors=True)
            meta_path.unlink(missing_ok=True)
            removed += 1
        return removed

    def _find_live_by_coord(self, coord: str) -> ScratchToken | None:
        # Linear scan over outstanding meta files is fine: TTL caps the
        # live set at a few hundred entries.
        for meta_path in self.root.glob("*.meta.json"):
            try:
                meta = json.loads(meta_path.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            if meta.get("coord") != coord:
                continue
            created_at = float(meta.get("created_at", 0))
            if self._now() - created_at > self.ttl_seconds:
                continue
            token = str(meta.get("token") or "")
            if not _is_valid_token(token):
                continue
            return ScratchToken(
                token=token,
                coord=coord,
                path=self.root / token / str(meta.get("blob", "blob")),
                created_at=created_at,
            )
        return None
