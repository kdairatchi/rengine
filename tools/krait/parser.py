# [sidecar-ok: tools/<name>/parser.py is the stock pattern alongside client.py]
"""Krait JSONL → fork Finding mapper.

Krait emits one JSON object per line with the shape documented in
~/krait/schemas/findings-v1.json: {type, method, url, injected_url,
payload, severity, confidence, note, evidence, poc_url?}.

We map each row onto the existing `tools.nuclei.parser.Finding`
dataclass that the fork's vuln_inventory already stores, so krait
findings surface in the same /surface/vulnerabilities UI as nuclei
without a parallel storage path.
"""

from __future__ import annotations

import hashlib
import json
from urllib.parse import urlsplit

from shared.definitions.vulnerabilities import Scanner
from tools.nuclei.parser import Finding

# Krait only emits above confidence 0.70 (per schema doc), so every
# row has one of these severities.
_SEVERITY_FALLBACK = "info"


def _fingerprint(scanner: str, type_: str, method: str, matched_at: str) -> str:
    raw = f"{scanner}|{type_}|{method}|{matched_at}"
    return hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest()


def _url_bits(url: str | None) -> tuple[str | None, str | None, int | None, str | None]:
    if not url or "://" not in url:
        return None, None, None, None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None, None, None, None
    host = parts.hostname
    scheme = (parts.scheme or "").lower() or None
    port = parts.port
    path = parts.path or None
    return host, scheme, port, path


def row_to_finding(row: dict) -> Finding | None:
    """One krait JSONL row → one Finding. Returns None on malformed row."""
    required = ("type", "method", "url", "injected_url", "severity")
    if not all(row.get(k) for k in required):
        return None

    type_raw = str(row["type"])
    type_key = type_raw.lower()
    method = str(row["method"])
    url = str(row["url"])
    injected_url = str(row["injected_url"])
    severity = str(row["severity"]).lower() or _SEVERITY_FALLBACK
    confidence = row.get("confidence")
    payload = str(row.get("payload", "") or "")
    note = row.get("note")
    evidence = row.get("evidence") or []
    if not isinstance(evidence, list):
        evidence = []
    poc_url = row.get("poc_url")

    host, scheme, port, path = _url_bits(injected_url or url)

    extra: dict = {
        "confidence": confidence,
        "payload": payload,
        "injected_url": injected_url,
    }
    if poc_url:
        extra["poc_url"] = str(poc_url)

    tags = ["krait", type_key] + [
        str(e) for e in evidence if isinstance(e, (str, int, float))
    ]

    return Finding(
        fingerprint=_fingerprint(Scanner.KRAIT.value, type_key, method, injected_url),
        scanner=Scanner.KRAIT.value,
        template_id=f"krait-{type_key}",
        template_name=type_raw,
        template_path=None,
        template_url=None,
        severity=severity,
        protocol="http",
        matcher_name=method,
        extractor_name=None,
        extracted_results=[str(e) for e in evidence if isinstance(e, str)],
        description=str(note) if note else None,
        impact=None,
        remediation=None,
        references=[],
        tags=tags,
        authors=["krait"],
        cve_ids=[],
        cwe_ids=[],
        cvss_metrics=None,
        cvss_score=None,
        epss_score=None,
        epss_percentile=None,
        cpe=None,
        is_kev=False,
        matched_at=injected_url,
        host=host,
        ip=None,
        port=port,
        scheme=scheme,
        url=url,
        path=path,
        request=None,
        response=None,
        curl_command=None,
    )


def parse_jsonl(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] != "{":
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if not isinstance(row, dict):
            continue
        f = row_to_finding(row)
        if f is not None:
            findings.append(f)
    return findings
