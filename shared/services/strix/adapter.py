"""Strix JSON findings → Vulnerability row dicts.

Strix emits findings as newline-delimited JSON (per run directory,
confirmed by its workspace mode). Each row carries a severity, title,
description, evidence, and — depending on the run mode — a URL or a
source location.

This adapter is pure: hands back a list of dicts suitable for the
existing `Vulnerability` upsert path. Fingerprint computation mirrors
ticket 35's shape (`sha256(capability|template|matched_at)[:16]`) so
operators see one dedup rule across all finding sources.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime

from shared.definitions.vulnerabilities import coerce_severity
from shared.utils.datetime import utc_now

_CAPABILITY = "strix.web_pentest"


@dataclass(frozen=True, slots=True)
class StrixFinding:
    """One entry from Strix's findings JSON."""

    title: str
    severity: str
    description: str = ""
    url: str | None = None
    cwe_ids: tuple[str, ...] = field(default_factory=tuple)
    cve_ids: tuple[str, ...] = field(default_factory=tuple)
    evidence: dict = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class StrixRunResult:
    """One Strix invocation's full output surface."""

    run_id: str
    target: str
    findings: tuple[StrixFinding, ...]
    tokens_in: int = 0
    tokens_out: int = 0
    exit_code: int = 0
    stderr: str = ""
    finished_at: datetime = field(default_factory=utc_now)


def _fingerprint(capability: str, template: str, matched_at: str) -> str:
    raw = f"{capability}|{template}|{matched_at}".encode()
    return hashlib.sha256(raw).hexdigest()[:16]


def _slugify(title: str) -> str:
    """Strix titles are free text; turn them into a stable template_id.

    Lowercase, collapse whitespace, keep only alnum + dots + dashes.
    Falls back to a hash prefix if the title is empty.
    """
    cleaned = "".join(
        c if c.isalnum() or c in ".-" else "-" for c in (title or "").lower()
    )
    cleaned = "-".join(filter(None, cleaned.split("-")))
    if not cleaned:
        return "strix." + hashlib.sha256(title.encode()).hexdigest()[:10]
    return "strix." + cleaned[:80]


def strix_findings_to_vuln_rows(
    result: StrixRunResult, *, scan_id: str | None = None
) -> list[dict]:
    """Return a list of row dicts ready for the Vulnerability upsert.

    The service layer (ticket 40b) is responsible for binding the row
    to a scan/target and calling the existing persist path. We stay
    pure to keep this testable without a DB.
    """
    rows: list[dict] = []
    for f in result.findings:
        template = _slugify(f.title)
        matched_at = f.url or result.target
        rows.append(
            {
                "capability_name": _CAPABILITY,
                "template_id": template,
                "template_name": f.title or template,
                "severity": coerce_severity(f.severity),
                "matched_at": matched_at,
                "fingerprint": _fingerprint(_CAPABILITY, template, matched_at),
                "cwe_ids": list(f.cwe_ids),
                "cve_ids": list(f.cve_ids),
                "description": f.description or None,
                "evidence": dict(f.evidence),
                "scan_id": scan_id,
                "first_seen": result.finished_at,
                "last_seen": result.finished_at,
            }
        )
    return rows
