"""Evidence bundle ingest service.

[sidecar-ok: new service for a new domain object; see package __init__
for the stock-pattern alignment.]

Takes a (HAR blob, screenshot blobs, metadata JSON) tuple from the
route layer and stores it privately on disk as:

    <MEDIA_ROOT>/evidence/<bundle_uuid>/
        har.json            — the researcher's HAR, as uploaded
        screenshot_0001.png — server-named, researcher filename discarded
        screenshot_0002.jpg
        manifest.json       — server-written inventory + sha256s

The researcher's own filename is NEVER echoed back as a storage path —
that avoids traversal / overwrite tricks entirely. Content-type is
enforced from magic bytes, not the multipart Content-Type the client
claimed.

Everything in the HAR is treated as UNVERIFIED context. The HAR may
contain live session cookies and bearer tokens; we document the
redaction policy in the response body for the researcher, we do NOT
automatically redact (automatic redaction is fragile and researchers
disagree about what counts).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from pathlib import Path

from shared.definitions.evidence_bundle import (
    MAX_HAR_BYTES,
    MAX_LABEL_LEN,
    MAX_META_BYTES,
    MAX_NOTE_LEN,
    MAX_RUN_ID_LEN,
    MAX_SCREENSHOT_BYTES,
    MAX_SCREENSHOTS,
    STORAGE_SUBDIR,
)


# The SQLModel is only imported when we're actually building a row —
# keeping it off the module import path lets unit tests exercise the
# validator surface without a sqlmodel/sqlalchemy runtime.
def _EvidenceBundle():  # noqa: N802
    from shared.models.evidence_bundle import EvidenceBundle

    return EvidenceBundle


# Magic-byte prefixes. We only accept the two image formats a browser
# capture tool actually produces (PNG is Chrome's default, JPEG is what
# a `scrot`/`screencapture`-piped tool emits).
_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"


@dataclass(slots=True)
class MetadataIn:
    account_label: str = ""
    run_id: str | None = None
    note: str | None = None


@dataclass(slots=True)
class ScreenshotIn:
    """One screenshot as handed in by the route layer."""

    data: bytes
    # Caller is expected to have already asserted len(data) > 0; the
    # service enforces the per-file and per-bundle ceilings.


@dataclass(slots=True)
class IngestedEvidenceBundle:
    # Typed as Any because EvidenceBundle is imported lazily inside
    # ingest() so tests can run without sqlmodel installed.
    bundle: object
    storage_dir: Path
    redaction_notice: str


class EvidenceBundleIngestError(Exception):
    """Raised with a stable (code, detail) for the route to map to HTTP."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class UnauthorizedTarget(Exception):
    """Current user is not authorized to attach evidence to this
    target. The route maps this to a 404 that matches the shape of a
    missing target — no existence oracle."""


def assert_target_access(
    *,
    target_project_id: uuid.UUID | None,
    access: frozenset[uuid.UUID] | None,
) -> None:
    """Project-scoped authz gate.

    `access` follows shared.services.project_access conventions:
      - None      → superuser / EVERY_PROJECT; all targets allowed
      - empty set → no project membership; nothing allowed
      - non-empty → must contain target_project_id

    Pulled out of the route so this file (service-level, no FastAPI,
    no DB) can unit-test the rule.
    """
    if target_project_id is None:
        raise UnauthorizedTarget("target has no project_id")
    if access is None:
        return  # superuser
    if target_project_id not in access:
        raise UnauthorizedTarget(
            "user is not a member of the target's project"
        )


REDACTION_NOTICE = (
    "Uploaded HAR captures are stored as-is. They commonly contain "
    "Authorization headers, session cookies, and CSRF tokens. Before "
    "sharing a bundle outside this reNgine instance, strip "
    "`request.headers[authorization]`, `request.cookies`, and any "
    "`Set-Cookie` entries from the HAR. The server does not redact "
    "automatically because the researcher owns the capture context."
)


class EvidenceBundleService:
    """Writes bundles to disk + builds the SQLModel row.

    The service does NOT open a database session or commit — the route
    layer owns transaction scope. This keeps the service testable
    against a fake storage root with no DB wired up.
    """

    def __init__(self, *, media_root: Path) -> None:
        self._media_root = media_root

    def ingest(
        self,
        *,
        target_id: uuid.UUID,
        uploader_id: uuid.UUID,
        har: bytes,
        screenshots: list[ScreenshotIn],
        metadata: MetadataIn,
    ) -> IngestedEvidenceBundle:
        self._validate_metadata(metadata)
        self._validate_har(har)
        self._validate_screenshots(screenshots)

        bundle_id = uuid.uuid4()
        rel_dir = f"{STORAGE_SUBDIR}/{bundle_id.hex}"
        abs_dir = self._media_root / rel_dir
        abs_dir.mkdir(parents=True, exist_ok=False)

        har_sha = hashlib.sha256(har).hexdigest()
        (abs_dir / "har.json").write_bytes(har)

        shot_entries = []
        total_bytes = 0
        for i, shot in enumerate(screenshots, start=1):
            ext = _detect_image_ext(shot.data)
            # ext is guaranteed non-None by _validate_screenshots.
            name = f"screenshot_{i:04d}.{ext}"
            (abs_dir / name).write_bytes(shot.data)
            shot_entries.append(
                {
                    "name": name,
                    "bytes": len(shot.data),
                    "sha256": hashlib.sha256(shot.data).hexdigest(),
                }
            )
            total_bytes += len(shot.data)

        manifest = {
            "bundle_id": bundle_id.hex,
            "target_id": str(target_id),
            "uploader_id": str(uploader_id),
            "account_label": metadata.account_label,
            "run_id": metadata.run_id,
            "note": metadata.note,
            "har": {
                "name": "har.json",
                "bytes": len(har),
                "sha256": har_sha,
            },
            "screenshots": shot_entries,
            "redaction_notice": REDACTION_NOTICE,
        }
        (abs_dir / "manifest.json").write_text(
            json.dumps(manifest, indent=2, sort_keys=True)
        )

        EvidenceBundle = _EvidenceBundle()
        row = EvidenceBundle(
            id=bundle_id,
            target_id=target_id,
            uploader_id=uploader_id,
            account_label=metadata.account_label,
            run_id=metadata.run_id,
            note=metadata.note,
            har_sha256=har_sha,
            har_bytes=len(har),
            screenshot_count=len(screenshots),
            screenshot_total_bytes=total_bytes,
            storage_dir=rel_dir,
        )

        return IngestedEvidenceBundle(
            bundle=row,
            storage_dir=abs_dir,
            redaction_notice=REDACTION_NOTICE,
        )

    # ---- validators ----

    def _validate_metadata(self, m: MetadataIn) -> None:
        if len(m.account_label) > MAX_LABEL_LEN:
            raise EvidenceBundleIngestError(
                "metadata.account_label_too_long",
                f"account_label must be <= {MAX_LABEL_LEN} chars",
            )
        if m.run_id is not None and len(m.run_id) > MAX_RUN_ID_LEN:
            raise EvidenceBundleIngestError(
                "metadata.run_id_too_long",
                f"run_id must be <= {MAX_RUN_ID_LEN} chars",
            )
        if m.note is not None and len(m.note) > MAX_NOTE_LEN:
            raise EvidenceBundleIngestError(
                "metadata.note_too_long",
                f"note must be <= {MAX_NOTE_LEN} chars",
            )

    def _validate_har(self, har: bytes) -> None:
        if not har:
            raise EvidenceBundleIngestError(
                "har.empty", "HAR body is empty"
            )
        if len(har) > MAX_HAR_BYTES:
            raise EvidenceBundleIngestError(
                "har.oversize",
                f"HAR must be <= {MAX_HAR_BYTES} bytes",
            )
        # HAR 1.2 spec: root is an object with a `log` key whose value
        # is an object with `entries` (array). We don't enforce the full
        # schema; we just reject anything that isn't recognisably a HAR.
        try:
            parsed = json.loads(har)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise EvidenceBundleIngestError(
                "har.not_json", f"HAR is not valid JSON: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise EvidenceBundleIngestError(
                "har.wrong_shape", "HAR root must be an object"
            )
        log = parsed.get("log")
        if not isinstance(log, dict) or not isinstance(
            log.get("entries"), list
        ):
            raise EvidenceBundleIngestError(
                "har.wrong_shape",
                "HAR must have log.entries (HAR 1.2 shape)",
            )

    def _validate_screenshots(
        self, shots: list[ScreenshotIn]
    ) -> None:
        if len(shots) > MAX_SCREENSHOTS:
            raise EvidenceBundleIngestError(
                "screenshots.too_many",
                f"at most {MAX_SCREENSHOTS} screenshots per bundle",
            )
        for i, shot in enumerate(shots):
            if not shot.data:
                raise EvidenceBundleIngestError(
                    "screenshots.empty",
                    f"screenshot[{i}] has empty body",
                )
            if len(shot.data) > MAX_SCREENSHOT_BYTES:
                raise EvidenceBundleIngestError(
                    "screenshots.oversize",
                    f"screenshot[{i}] must be <= {MAX_SCREENSHOT_BYTES} bytes",
                )
            if _detect_image_ext(shot.data) is None:
                raise EvidenceBundleIngestError(
                    "screenshots.bad_magic",
                    f"screenshot[{i}] is not a PNG or JPEG (magic bytes)",
                )


def _detect_image_ext(data: bytes) -> str | None:
    if data.startswith(_PNG_MAGIC):
        return "png"
    if data.startswith(_JPEG_MAGIC):
        return "jpg"
    return None


def validate_metadata_envelope(raw: bytes) -> MetadataIn:
    """Parse the metadata.json part. Raises EvidenceBundleIngestError.

    Route-level helper so the service never sees untyped JSON.
    """
    if len(raw) > MAX_META_BYTES:
        raise EvidenceBundleIngestError(
            "metadata.oversize",
            f"metadata.json must be <= {MAX_META_BYTES} bytes",
        )
    try:
        parsed = json.loads(raw) if raw else {}
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceBundleIngestError(
            "metadata.not_json",
            f"metadata.json is not valid JSON: {exc}",
        ) from exc
    if not isinstance(parsed, dict):
        raise EvidenceBundleIngestError(
            "metadata.wrong_shape",
            "metadata.json must be a JSON object",
        )

    def _str_field(key: str) -> str | None:
        v = parsed.get(key)
        if v is None:
            return None
        if not isinstance(v, str):
            raise EvidenceBundleIngestError(
                f"metadata.{key}_wrong_type",
                f"{key} must be a string",
            )
        return v

    label = _str_field("account_label") or ""
    return MetadataIn(
        account_label=label,
        run_id=_str_field("run_id"),
        note=_str_field("note"),
    )
