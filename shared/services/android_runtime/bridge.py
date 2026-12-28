"""Ticket 49-01 — AndroidRun findings → BinaryFinding bridge.

Pure function that turns an AndroidRun's `result_json` + a
`binary_id` + optional `project_id` into the row dicts for
`BinaryFinding`. Mirrors `shared/services/strix/bridge.py`
exactly in shape so the downstream upsert path is the same.

Only succeeded runs should pass their `result_json` through; a
failed-run path writes nothing, in line with ADR-0004 (no
fabricated findings).

Capability naming:
    android.dynamic_analysis.<runtime>

so a triager can tell a redroid+Frida finding from a mobsf one
even though both bridge through the same code.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime

from shared.utils.datetime import utc_now


_CAPABILITY_PREFIX = "android.dynamic_analysis"
_VALID_SEVERITY = frozenset(
    ("critical", "high", "medium", "low", "info", "unknown")
)


def _coerce_severity(raw: str | None) -> str:
    if not raw:
        return "unknown"
    s = raw.strip().lower()
    return s if s in _VALID_SEVERITY else "unknown"


def _fingerprint(capability: str, category: str, title: str) -> str:
    """Shape matches ticket 35's finding_fingerprint — so a given
    Android finding keeps its triage decision across re-runs of
    the same APK."""
    raw = f"{capability}|{category}|{title}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def _slug(category: str, title: str) -> str:
    """Cheap, stable template_id. Prefers the category (which Frida
    scripts set from a small vocabulary — network.cleartext,
    ipc.exported, storage.sqlite, meta.frida_run, …) and falls back
    to a title-slug when the adapter forgot to set one."""
    raw = (category or "").strip() or (title or "").strip()
    cleaned = "".join(c if c.isalnum() else "_" for c in raw.lower()).strip("_")
    if cleaned:
        return f"android.{cleaned[:80]}"
    # Last-resort hash of the title so two unnamed findings do not
    # collapse into one upsert.
    h = hashlib.sha256((title or "").encode()).hexdigest()[:12]
    return f"android.unnamed.{h}"


def android_findings_to_binary_rows(
    result_json: dict,
    *,
    binary_id: uuid.UUID,
    project_id: uuid.UUID | None,
    runtime: str,
    now: datetime | None = None,
) -> list[dict]:
    """Build the upsert payload for `binary_findings`.

    `result_json` is what `android_run._serialize` wrote; a missing
    or malformed payload returns [].
    """
    at = now or utc_now()
    capability = f"{_CAPABILITY_PREFIX}.{(runtime or 'unknown').strip() or 'unknown'}"
    findings = (result_json or {}).get("findings") or []
    out: list[dict] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        title = str(f.get("title") or "")
        category = str(f.get("category") or "")
        template_id = _slug(category, title)
        fp = _fingerprint(capability, category, title)
        evidence_raw = f.get("evidence") or {}
        evidence = dict(evidence_raw) if isinstance(evidence_raw, dict) else {}
        out.append(
            {
                "id": uuid.uuid4(),
                "binary_id": binary_id,
                "project_id": project_id,
                "capability_name": capability,
                "template_id": template_id,
                "severity": _coerce_severity(f.get("severity")),
                "matched_at": title or category or template_id,
                "fingerprint": fp,
                "cwe_ids": list(f.get("cwe_ids") or []),
                "cve_ids": list(f.get("cve_ids") or []),
                "description": f.get("description") or None,
                "evidence": evidence,
                "first_seen": at,
                "last_seen": at,
            }
        )
    return out
