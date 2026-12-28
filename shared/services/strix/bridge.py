"""Ticket 40c — Strix findings → BinaryFinding bridge.

Pure function that turns a StrixRun's `result_json` + a `binary_id`
into the row dicts that `BinaryFindingService.persist_from_analysis`
would produce. Keeps the DB-insert code in the service; here is just
the shape conversion.

Only runs when the StrixRun has `binary_id` set (source-mode via
ticket 41). URL-mode runs stay in `result_json` for now.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime

from shared.utils.datetime import utc_now


_CAPABILITY_NAME = "strix.source_audit"
_VALID_SEVERITY = frozenset(
    ("critical", "high", "medium", "low", "info", "unknown")
)


def _coerce_severity(raw: str | None) -> str:
    if not raw:
        return "unknown"
    s = raw.strip().lower()
    return s if s in _VALID_SEVERITY else "unknown"


def _fingerprint(template_id: str, matched_at: str) -> str:
    """Same shape as ticket 35's finding_fingerprint — so a Strix finding
    on an endpoint keeps its triage decision across re-runs."""
    raw = f"{_CAPABILITY_NAME}|{template_id}|{matched_at}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def _slug(title: str) -> str:
    """Cheap slug for template_id when Strix emits a free-text title."""
    cleaned = "".join(
        c if c.isalnum() else "_" for c in (title or "").lower()
    ).strip("_")
    if cleaned:
        return f"strix.{cleaned[:80]}"
    # Fall back to a hash prefix when the title is empty/all-symbols.
    h = hashlib.sha256((title or "").encode()).hexdigest()[:12]
    return f"strix.unnamed.{h}"


def strix_findings_to_binary_rows(
    result_json: dict,
    *,
    binary_id: uuid.UUID,
    project_id: uuid.UUID | None,
    now: datetime | None = None,
) -> list[dict]:
    """Build the upsert payload for `binary_findings`.

    `result_json` is what `StrixRunService` wrote (see strix_run.py
    `_serialize_result`). An empty or malformed payload returns [].
    """
    at = now or utc_now()
    findings = (result_json or {}).get("findings") or []
    out: list[dict] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        title = f.get("title") or ""
        url = f.get("url") or ""
        template_id = _slug(title)
        matched_at = url or title or ""
        fp = _fingerprint(template_id, matched_at)
        out.append(
            {
                "id": uuid.uuid4(),
                "binary_id": binary_id,
                "project_id": project_id,
                "capability_name": _CAPABILITY_NAME,
                "template_id": template_id,
                "severity": _coerce_severity(f.get("severity")),
                "matched_at": matched_at,
                "fingerprint": fp,
                "cwe_ids": list(f.get("cwe_ids") or []),
                "cve_ids": list(f.get("cve_ids") or []),
                "description": f.get("description") or None,
                "evidence": dict(f.get("evidence") or {}),
                "first_seen": at,
                "last_seen": at,
            }
        )
    return out
