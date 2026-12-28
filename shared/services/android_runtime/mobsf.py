"""Ticket 42c — MobSF-backed Android runtime.

Real client for the Mobile Security Framework REST API. Feature-gated
behind `MOBSF_URL` + `MOBSF_API_KEY`. When either is unset,
`build_adapter("mobsf")` raises `NotImplementedError` at factory time
so a worker without a configured MobSF service cannot silently emit
pretend findings (ADR-0004).

Flow:
    POST /api/v1/upload          multipart file= → hash
    POST /api/v1/scan            hash, scan_type=apk → normalized report
    GET  /api/v1/report_json     hash → full JSON on demand

MobSF's scan endpoint blocks until static analysis completes; dynamic
analysis requires an attached device/emulator on the MobSF side and
is not driven from this adapter (redroid.py covers that path on this
worker). Severity strings come from MobSF verbatim; the adapter
normalizes them to the fork's {low, medium, high, critical, info}
set and maps everything else to `info` rather than dropping rows.

Reference: MobSF REST API docs, mobsf/Mobile-Security-Framework-MobSF.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import httpx

from shared.logging import get_logger
from shared.services.android_runtime.adapter import (
    AndroidFinding,
    AndroidRunResult,
)


logger = get_logger(__name__)


_URL = (os.environ.get("MOBSF_URL") or "").strip().rstrip("/")
_KEY = (os.environ.get("MOBSF_API_KEY") or "").strip()
_TIMEOUT_SEC = float(os.environ.get("MOBSF_TIMEOUT_SEC", "600"))
_CONNECT_TIMEOUT_SEC = float(
    os.environ.get("MOBSF_CONNECT_TIMEOUT_SEC", "15")
)
_ENABLED = bool(_URL and _KEY)


_SEVERITY_MAP = {
    "high": "high",
    "warning": "medium",
    "info": "low",
    "secure": "info",
    "good": "info",
    "hotspot": "medium",
    "critical": "critical",
    "medium": "medium",
    "low": "low",
}


def enabled() -> bool:
    """True iff the worker has a MobSF service configured."""
    return _ENABLED


def _normalize_severity(raw: object) -> str:
    key = str(raw or "").strip().lower()
    return _SEVERITY_MAP.get(key, "info")


def _finding_from(section: str, key: str, row: dict) -> AndroidFinding:
    severity = _normalize_severity(row.get("severity"))
    title = (
        str(row.get("title") or row.get("metadata", {}).get("description") or key)[:300]
    )
    description = row.get("description") or row.get("desc") or None
    if isinstance(description, dict):
        description = description.get("long") or description.get("short")
    evidence: dict = {"mobsf_section": section, "mobsf_key": key}
    for field_name in ("files", "metadata", "cwe", "owasp", "masvs"):
        value = row.get(field_name)
        if value:
            evidence[field_name] = value
    return AndroidFinding(
        title=title,
        severity=severity,
        category=f"mobsf.{section}.{key}",
        description=description if isinstance(description, str) else None,
        evidence=evidence,
        observed_at=datetime.now(timezone.utc),
    )


def _findings_from_report(report: dict) -> list[AndroidFinding]:
    """MobSF returns findings grouped into many nested sections.

    Sections we consume today — all documented in MobSF's OpenAPI
    schema and present on current MobSF releases:
      - code_analysis.findings        (source code rules)
      - manifest_analysis.manifest_findings (Android manifest issues)
      - permissions                   (dangerous perms, by name)
      - cert_analysis.certificate_findings
      - network_security.network_findings
      - binary_analysis               (SO/DEX findings)
    Unknown sections are ignored — the report is tolerant because
    MobSF's shape evolves between releases.
    """
    findings: list[AndroidFinding] = []

    def _walk(section: str, body: object) -> None:
        if not isinstance(body, dict):
            return
        for key, row in body.items():
            if isinstance(row, dict):
                findings.append(_finding_from(section, key, row))

    code = report.get("code_analysis") or {}
    _walk("code_analysis", code.get("findings"))

    manifest = report.get("manifest_analysis") or {}
    manifest_items = manifest.get("manifest_findings")
    if isinstance(manifest_items, list):
        for idx, row in enumerate(manifest_items):
            if isinstance(row, dict):
                findings.append(_finding_from("manifest", str(idx), row))

    _walk("permissions", report.get("permissions"))

    cert = report.get("certificate_analysis") or {}
    cert_items = cert.get("certificate_findings")
    if isinstance(cert_items, list):
        for idx, row in enumerate(cert_items):
            if isinstance(row, dict):
                findings.append(_finding_from("cert", str(idx), row))

    net = report.get("network_security") or {}
    net_items = net.get("network_findings")
    if isinstance(net_items, list):
        for idx, row in enumerate(net_items):
            if isinstance(row, dict):
                findings.append(_finding_from("network", str(idx), row))

    _walk("binary_analysis", report.get("binary_analysis"))

    return findings


class MobSFRuntime:
    """Drive a configured MobSF service against an APK, parse its report."""

    name = "mobsf"

    def __init__(
        self,
        url: str | None = None,
        api_key: str | None = None,
        timeout_sec: float | None = None,
    ) -> None:
        self._url = (url or _URL).rstrip("/")
        self._key = api_key or _KEY
        self._timeout = timeout_sec or _TIMEOUT_SEC
        if not self._url or not self._key:
            raise RuntimeError(
                "MobSFRuntime requires MOBSF_URL + MOBSF_API_KEY"
            )

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._url,
            timeout=httpx.Timeout(self._timeout, connect=_CONNECT_TIMEOUT_SEC),
            headers={"Authorization": self._key},
            follow_redirects=True,
        )

    async def _upload(
        self, client: httpx.AsyncClient, apk_path: Path
    ) -> dict:
        with apk_path.open("rb") as f:
            files = {
                "file": (apk_path.name, f, "application/vnd.android.package-archive"),
            }
            r = await client.post("/api/v1/upload", files=files)
        r.raise_for_status()
        return r.json()

    async def _scan(
        self, client: httpx.AsyncClient, upload: dict
    ) -> dict:
        data = {
            "hash": upload["hash"],
            "scan_type": upload.get("scan_type", "apk"),
            "file_name": upload["file_name"],
        }
        r = await client.post("/api/v1/scan", data=data)
        r.raise_for_status()
        return r.json()

    async def run(
        self,
        *,
        run_id: str,
        binary_id: str,
        apk_path: Path,
        frida_scripts: list[str],
        test_plan: str | None,
        **options,
    ) -> AndroidRunResult:
        # frida_scripts and test_plan are redroid-specific — accepted
        # and ignored by MobSF so the shared API surface stays uniform.
        _ = frida_scripts, test_plan, options

        if not apk_path.exists():
            return AndroidRunResult(
                run_id=run_id,
                binary_id=binary_id,
                runtime=self.name,
                exit_code=66,  # EX_NOINPUT
                findings=[],
                stderr=f"apk not found: {apk_path}",
            )

        try:
            async with self._client() as client:
                upload = await self._upload(client, apk_path)
                report = await self._scan(client, upload)
        except httpx.HTTPStatusError as e:
            body = ""
            try:
                body = e.response.text[:800]
            except Exception:
                pass
            return AndroidRunResult(
                run_id=run_id,
                binary_id=binary_id,
                runtime=self.name,
                exit_code=e.response.status_code,
                findings=[],
                stderr=f"mobsf http {e.response.status_code}: {body}",
            )
        except httpx.HTTPError as e:
            return AndroidRunResult(
                run_id=run_id,
                binary_id=binary_id,
                runtime=self.name,
                exit_code=74,  # EX_IOERR
                findings=[],
                stderr=f"mobsf transport error: {type(e).__name__}: {e}",
            )

        findings = _findings_from_report(report)
        return AndroidRunResult(
            run_id=run_id,
            binary_id=binary_id,
            runtime=self.name,
            exit_code=0,
            findings=findings,
            stderr="",
        )
