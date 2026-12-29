"""T-100 — noir scan results → BinaryFinding bridge.

Pure function that turns a noir JSON output + a `binary_id` into the
row dicts that `BinaryFindingService.persist_from_analysis` would
produce. Mirrors shared/services/strix/bridge.py line-for-line in
shape so the two providers write compatible BinaryFinding rows.

Noir emits a list of endpoints with optional sinks and passive-scan
alerts. We treat every ENDPOINT as an "endpoint discovered" finding
(severity=info — operator gets attack surface map from it) and every
ALERT as a severity-graded finding (passive-scan hits have real
signal).
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from typing import Any

from shared.utils.datetime import utc_now

_CAPABILITY_NAME = "noir.source_audit"
_VALID_SEVERITY = frozenset(
    ("critical", "high", "medium", "low", "info", "unknown")
)


def _coerce_severity(raw: str | None) -> str:
    if not raw:
        return "unknown"
    s = raw.strip().lower()
    return s if s in _VALID_SEVERITY else "unknown"


def _fingerprint(template_id: str, matched_at: str) -> str:
    raw = f"{_CAPABILITY_NAME}|{template_id}|{matched_at}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()[:16]


def _slug(name: str) -> str:
    cleaned = "".join(
        c if c.isalnum() else "_" for c in (name or "").lower()
    ).strip("_")
    if cleaned:
        return f"noir.{cleaned[:80]}"
    h = hashlib.sha256((name or "").encode()).hexdigest()[:12]
    return f"noir.unnamed.{h}"


def _endpoint_signature(item: dict) -> str:
    """Stable identifier for a noir endpoint row.

    Noir v1.5.0 emits `method` + `url` for every endpoint; combine
    them so the same route with the same method collapses on re-run.
    """
    method = str(item.get("method") or "").upper() or "ANY"
    url = str(item.get("url") or "")
    return f"{method} {url}"


def _first_code_path(e: dict) -> tuple[str | None, int | None]:
    """Pull the first (file, line) tuple out of noir's nested shape.

    v1.5.0 shape: `{"details": {"code_paths": [{"path": ..., "line": ...}]}}`.
    """
    details = e.get("details") or {}
    paths = details.get("code_paths") or []
    if paths and isinstance(paths[0], dict):
        return paths[0].get("path"), paths[0].get("line")
    return None, None


def noir_findings_to_binary_rows(
    result_json: dict | None,
    *,
    binary_id: uuid.UUID,
    project_id: uuid.UUID | None,
    now: datetime | None = None,
) -> list[dict]:
    """Build the upsert payload for `binary_findings`.

    `result_json` is what the Celery task wrote (see
    `worker/app/tasks/noir.py::run`). An empty or malformed payload
    returns [].
    """
    at = now or utc_now()
    if not result_json:
        return []

    out: list[dict] = []

    endpoints = result_json.get("endpoints") or []
    for e in endpoints:
        if not isinstance(e, dict):
            continue
        matched_at = _endpoint_signature(e)
        protocol = str(e.get("protocol") or e.get("type") or "http")
        template_id = _slug(f"endpoint.{protocol}")
        fp = _fingerprint(template_id, matched_at)
        severity = "info"
        description = f"noir discovered endpoint {matched_at}"
        tags = e.get("tags") or []
        if tags:
            description += f" (tags: {','.join(sorted(map(str, tags)))})"
        file_path, line_no = _first_code_path(e)
        if file_path:
            description += f" at {file_path}:{line_no or '?'}"
        out.append(_row(
            binary_id, project_id, template_id, severity, matched_at,
            description, evidence={"endpoint": _compact_endpoint(e)},
            fp=fp, at=at,
        ))

    # v1.5.0 key is `passive_results`; _parse_noir_json normalizes it to
    # `alerts`, and we also accept the raw key defensively.
    alerts = (
        result_json.get("alerts")
        or result_json.get("passive_results")
        or result_json.get("rules")
        or []
    )
    for a in alerts:
        if not isinstance(a, dict):
            continue
        rule_id = str(
            a.get("id")
            or a.get("rule_id")
            or a.get("rule")
            or a.get("name")
            or "unknown"
        )
        matched_at = (
            a.get("file")
            or a.get("path")
            or a.get("url")
            or a.get("location")
            or rule_id
        )
        template_id = _slug(f"rule.{rule_id}")
        fp = _fingerprint(template_id, str(matched_at))
        severity = _coerce_severity(a.get("severity") or a.get("level"))
        description = (
            a.get("description") or a.get("message") or a.get("title") or rule_id
        )
        out.append(_row(
            binary_id, project_id, template_id, severity, str(matched_at),
            description, evidence={"alert": a},
            fp=fp, at=at,
        ))

    return out


def _compact_endpoint(e: dict) -> dict[str, Any]:
    """Keep the endpoint fields that matter; drop debug noise.

    Noir v1.5.0 top-level: method, url, protocol, kind, tags, params,
    callees, internal, details.
    """
    keep = (
        "method", "url", "protocol", "kind", "tags", "params",
        "callees", "internal",
    )
    out = {k: e[k] for k in keep if k in e}
    details = e.get("details") or {}
    code_paths = details.get("code_paths") or []
    if code_paths:
        # Trim to the first 3 — enough for operator context, bounds row size.
        out["code_paths"] = code_paths[:3]
    tech = details.get("technology")
    if tech:
        out["technology"] = tech
    return out


def _row(
    binary_id: uuid.UUID,
    project_id: uuid.UUID | None,
    template_id: str,
    severity: str,
    matched_at: str,
    description: str,
    evidence: dict,
    fp: str,
    at: datetime,
) -> dict:
    return {
        "id": uuid.uuid4(),
        "binary_id": binary_id,
        "project_id": project_id,
        "capability_name": _CAPABILITY_NAME,
        "template_id": template_id,
        "severity": _coerce_severity(severity),
        "matched_at": matched_at,
        "fingerprint": fp,
        "cwe_ids": [],
        "cve_ids": [],
        "description": description,
        "evidence": evidence,
        "first_seen": at,
        "last_seen": at,
    }
