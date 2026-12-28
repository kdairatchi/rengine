"""Pure-function parser + registry client for the npm_audit scanner.

[sidecar-ok: parser module per the stock tools/<name>/parser.py pattern
(see tools/nuclei/parser.py); keeps DB-coupled scanner code separate so
host-side unit tests can import parse helpers without the SQL stack.]

Exports:
- `parse_coord(url)`: npm tarball URL → (name, version)
- `fetch(coords)`: POST /-/npm/v1/security/advisories/bulk
- `finding_from_advisory(...)`: npm advisory dict → Finding row

API: https://docs.npmjs.com/cli/v10/commands/npm-audit#registry-api
Keyless, POST body/response shape:
    {"<name>": ["<version>", ...]}
    -> {"<name>": [{"id", "url", "title", "severity",
                    "vulnerable_versions", "cwe", "cvss": {...}}, ...]}
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import urllib.error
import urllib.request
import uuid

from tools.nuclei.parser import Finding

logger = logging.getLogger(__name__)

API_URL = "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk"
TIMEOUT = 30.0
USER_AGENT = "rengine-fork/npm_audit"
# Scoped names keep the slash in the registry path (`@scope/pkg`);
# tarball basename is the unscoped segment. Both shapes captured.
_TARBALL_RE = re.compile(
    r"^https://registry\.npmjs\.org/"
    r"(?P<name>(?:@[^/]+/)?[^/]+)"
    r"/-/[^/]+-(?P<version>[0-9][^/]*?)\.tgz$"
)
# npm severity vocabulary aligns with ours except "moderate".
_SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "moderate": "medium",
    "low": "low",
    "info": "info",
}


def parse_coord(source_url: str) -> tuple[str, str] | None:
    m = _TARBALL_RE.match(source_url or "")
    if not m:
        return None
    return m.group("name"), m.group("version")


def fingerprint(binary_id: uuid.UUID, advisory_id: int) -> str:
    """One row per (binary, advisory); re-runs are idempotent."""
    raw = f"npm_audit|{binary_id}|{advisory_id}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def coerce_severity(raw: object) -> str:
    """Advisory severity → stock severity vocabulary. Non-str maps to info."""
    if not isinstance(raw, str) or not raw:
        return "info"
    return _SEVERITY_MAP.get(raw.strip().lower(), "info")


def finding_from_advisory(
    *,
    binary_id: uuid.UUID,
    coord: tuple[str, str],
    advisory: dict,
) -> Finding | None:
    """Advisories without a numeric id are unusable — fingerprint needs one."""
    raw_id = advisory.get("id")
    if not isinstance(raw_id, int):
        return None
    name, version = coord
    cvss = advisory.get("cvss") or {}
    cvss_score = cvss.get("score") if isinstance(cvss, dict) else None
    cvss_vector = cvss.get("vectorString") if isinstance(cvss, dict) else None
    title = advisory.get("title") or f"advisory #{raw_id}"
    url = advisory.get("url") or ""
    raw_cwe = advisory.get("cwe")
    cwe_ids = (
        [c for c in raw_cwe if isinstance(c, str)]
        if isinstance(raw_cwe, list)
        else []
    )
    severity = coerce_severity(advisory.get("severity"))
    return Finding(
        fingerprint=fingerprint(binary_id, raw_id),
        scanner="npm_audit",
        template_id=f"npm.advisory.{raw_id}",
        template_name=f"{name}@{version}: {title}",
        template_path=None,
        template_url=url or None,
        severity=severity,
        protocol="npm",
        matcher_name=None,
        extractor_name=None,
        extracted_results=[f"{name}@{version}"],
        description=title,
        impact=None,
        remediation=(
            f"vulnerable_versions: {advisory.get('vulnerable_versions') or 'n/a'}"
        ),
        references=[url] if url else [],
        tags=["npm", "advisory", severity],
        authors=[],
        cve_ids=[],
        cwe_ids=cwe_ids,
        cvss_metrics=cvss_vector if isinstance(cvss_vector, str) else None,
        cvss_score=float(cvss_score) if isinstance(cvss_score, (int, float)) else None,
        epss_score=None,
        epss_percentile=None,
        cpe=None,
        is_kev=False,
        matched_at=f"pkg:npm/{name}@{version}",
        host=None,
        ip=None,
        port=None,
        scheme=None,
        url=url or None,
        path=None,
        request=None,
        response=None,
        curl_command=None,
        extra={
            "npm_advisory_id": raw_id,
            "vulnerable_versions": advisory.get("vulnerable_versions") or "",
        },
        binary_id=binary_id,
    )


MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB


def fetch(coords: dict[str, list[str]]) -> dict[str, list[dict]] | None:
    """POST the coord set.

    Returns the parsed response dict — `{}` means "the registry answered
    and reported no advisories" (a success). `None` means the call never
    completed cleanly (network error, timeout, non-JSON, non-dict, or
    truncated-read). Callers must distinguish these so they can emit
    FAILED coverage instead of silently reporting "0 findings".
    """
    if not coords:
        return {}
    data = json.dumps(coords).encode("utf-8")
    req = urllib.request.Request(
        API_URL,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            payload = resp.read(MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        # OSError covers IncompleteRead, ConnectionResetError, and the
        # rest of socket's error tree on top of URLError's own.
        logger.warning("npm_audit fetch failed: %s", exc)
        return None
    if len(payload) > MAX_RESPONSE_BYTES:
        logger.warning(
            "npm_audit response exceeded %d bytes; treating as failure",
            MAX_RESPONSE_BYTES,
        )
        return None
    try:
        parsed = json.loads(payload.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        logger.warning("npm_audit non-json response")
        return None
    if not isinstance(parsed, dict):
        return None
    return {
        name: advisories
        for name, advisories in parsed.items()
        if isinstance(name, str) and isinstance(advisories, list)
    }
