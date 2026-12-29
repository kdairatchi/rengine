"""Pure-function parser for the jwt-hack subprocess wrapper.

[sidecar-ok: parser module per the stock tools/<name>/parser.py pattern
(see tools/npm_audit/parser.py). Pure helpers so host-side unit tests
can exercise the shape without the subprocess stack.]

jwt-hack v2.6.0 (hahwul/jwt-hack) emits a clean JSON object on
`jwt-hack scan <TOKEN> --json`:

    {
      "success": true,
      "token_type": "jwt",
      "algorithm": "HS256",
      "typ": "JWT",
      "strict_decode_ok": true,
      "strict_decode_error": null,
      "results": [
        {"name": "...", "vulnerable": true, "details": "...",
         "severity": "HIGH"},
        ...
      ]
    }

Our Secret.state transition:
  - strict_decode_ok = false → expired (malformed)
  - any result.vulnerable = true → stay exposed (confirmed as live-attackable)
  - all vulnerable = false → stay exposed (decodable but no adversarial finding)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field


SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}


@dataclass
class ScanFinding:
    name: str
    vulnerable: bool
    severity: str
    details: str = ""


@dataclass
class ScanResult:
    success: bool
    algorithm: str = ""
    token_type: str = ""
    strict_decode_ok: bool = False
    strict_decode_error: str | None = None
    findings: list[ScanFinding] = field(default_factory=list)
    raw_stdout: str = ""

    @property
    def vulnerabilities(self) -> list[ScanFinding]:
        return [f for f in self.findings if f.vulnerable]

    @property
    def worst_severity(self) -> str | None:
        """The highest severity among `vulnerable=true` findings, or None."""
        vulns = self.vulnerabilities
        if not vulns:
            return None
        return max(vulns, key=lambda f: SEVERITY_RANK.get(f.severity, -1)).severity


def parse_scan_json(stdout: str) -> ScanResult | None:
    """Parse the JSON object jwt-hack scan --json emits.

    jwt-hack suppresses its banner with --json, so stdout is expected
    to be a single JSON object. We still fall back to locating the
    trailing `{…}` block in case a future version re-adds the banner.
    Returns None if nothing parseable comes out.
    """
    if not stdout or not stdout.strip():
        return None

    # Fast path: whole stdout is the JSON object.
    try:
        obj = json.loads(stdout)
    except json.JSONDecodeError:
        obj = None

    # Fallback: scan for last `{…}` the way we do for keyhound, in case
    # a future jwt-hack release stops suppressing the banner on --json.
    if not isinstance(obj, dict):
        end = stdout.rfind("}")
        if end == -1:
            return None
        depth = 0
        start = -1
        for i in range(end, -1, -1):
            ch = stdout[i]
            if ch == "}":
                depth += 1
            elif ch == "{":
                depth -= 1
                if depth == 0:
                    start = i
                    break
        if start == -1:
            return None
        try:
            obj = json.loads(stdout[start : end + 1])
        except json.JSONDecodeError:
            return None
        if not isinstance(obj, dict):
            return None

    findings = []
    for row in obj.get("results") or []:
        if not isinstance(row, dict):
            continue
        findings.append(
            ScanFinding(
                name=str(row.get("name") or ""),
                vulnerable=bool(row.get("vulnerable")),
                severity=str(row.get("severity") or "INFO").upper(),
                details=str(row.get("details") or ""),
            )
        )

    return ScanResult(
        success=bool(obj.get("success")),
        algorithm=str(obj.get("algorithm") or ""),
        token_type=str(obj.get("token_type") or ""),
        strict_decode_ok=bool(obj.get("strict_decode_ok")),
        strict_decode_error=obj.get("strict_decode_error"),
        findings=findings,
        raw_stdout=stdout,
    )
