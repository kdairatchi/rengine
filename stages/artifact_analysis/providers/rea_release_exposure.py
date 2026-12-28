"""Real `rea audit-release-exposure` ArtifactProvider.

Invokes the `rea` CLI (`npm install -g rea-agents` — installed in the
worker container by `worker/Dockerfile`) as a subprocess against the
content-addressed blob path, parses rea's JSON evidence envelope, and
emits one `ArtifactFinding` per `exposed` check.

Graceful degradation: if `rea` is not on $PATH (dev box, mismatched
image, removed by operator), the provider logs and returns zero
findings — the stage still runs, baseline providers still fire.

Contract (what the subprocess emits):
- stdout = one JSON object with a top-level `normalized_result.checks[]`
- each check has {id, status, severity, confidence, observation, locations,
  remediation}
- status ∈ {exposed, not_observed, unknown, not_assessed}
- severity ∈ {high, medium, low, info} or null

Only `status == "exposed"` checks become findings. Everything else is
evidence rea observed but found nothing wrong with, and is dropped.

Per CLAUDE.md: `exec` with a list argv, no shell, scope-checked content-
addressed path, bounded timeout, sandboxed via the worker container's
non-root rengine user.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
from dataclasses import dataclass
from typing import Any

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    ArtifactProvider,
    IngestedBlob,
)

logger = logging.getLogger(__name__)

# Subprocess timeout — rea audits on a ~500MiB cap should finish inside 2m
# except for very dense Electron asars. Keep it below the worker's task
# timeout so a stuck call doesn't block the whole stage.
_REA_TIMEOUT_S = float(os.environ.get("REA_AUDIT_TIMEOUT_S", "180"))

# Severity map: rea's severity ↔ reNgine Vulnerability.severity vocabulary.
_SEVERITY_MAP = {
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "LOW",
    None: "LOW",
}

# Which ArtifactKinds rea's release-exposure audit covers meaningfully.
# UNKNOWN runs opportunistically (rea itself refuses what it can't handle).
_SUPPORTED_KINDS = frozenset(
    {
        ArtifactKind.ELF,
        ArtifactKind.PE,
        ArtifactKind.MACHO,
        ArtifactKind.MACHO_UNIVERSAL,
        ArtifactKind.APK,
        ArtifactKind.UNKNOWN,
    }
)

# CWE hints per rea check id. rea does not emit CWE directly, so we map
# conservatively: operator can refine in the UI.
_CHECK_CWE: dict[str, tuple[str, ...]] = {
    "packaging.extractable_payload": ("CWE-540",),
    "native.debug_companions": ("CWE-540",),
    "native.pdb_path": ("CWE-540",),
    "go.build_paths": ("CWE-200",),
    "rust.dependency_metadata": ("CWE-200",),
    "native.hardening": ("CWE-693",),
    "macho.hardened_runtime": ("CWE-693",),
    "electron.run_as_node": ("CWE-250",),
    "electron.asar_integrity": ("CWE-345",),
    "electron.only_load_from_asar": ("CWE-345",),
    "electron.node_cli_inspect": ("CWE-489",),
    "javascript.source_map_sources": ("CWE-540",),
    "javascript.source_maps": ("CWE-540",),
    "text.credential_markers": ("CWE-798",),
    "android.manifest": ("CWE-693",),
}


@dataclass(frozen=True, slots=True)
class ReaExposureResult:
    """Parsed rea output; exposed if `returncode == 0` and it decoded."""

    returncode: int
    checks: tuple[dict[str, Any], ...]
    raw_stderr: str


async def _invoke_rea(blob_path: str) -> ReaExposureResult:
    """Spawn `rea audit-release-exposure <path> --format json --no-retain`."""
    bin_path = shutil.which("rea")
    if not bin_path:
        logger.warning("rea binary not on $PATH — install rea-agents (worker image)")
        return ReaExposureResult(returncode=127, checks=(), raw_stderr="rea not installed")

    argv = [
        bin_path,
        "audit-release-exposure",
        blob_path,
        "--format",
        "json",
        "--no-retain",
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=_REA_TIMEOUT_S
        )
    except (asyncio.TimeoutError, TimeoutError):
        logger.warning("rea audit-release-exposure timed out on %s", blob_path)
        return ReaExposureResult(returncode=124, checks=(), raw_stderr="rea timed out")
    except FileNotFoundError:
        return ReaExposureResult(returncode=127, checks=(), raw_stderr="rea not found")

    rc = proc.returncode if proc.returncode is not None else -1
    stderr_s = stderr.decode(errors="replace")
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        logger.warning(
            "rea stdout was not JSON (rc=%s stderr=%s)", rc, stderr_s[:200]
        )
        return ReaExposureResult(returncode=rc, checks=(), raw_stderr=stderr_s)

    normalized = payload.get("normalized_result") or {}
    checks = tuple(normalized.get("checks") or ())
    return ReaExposureResult(returncode=rc, checks=checks, raw_stderr=stderr_s)


def _finding_from_check(
    sha256: str, check: dict[str, Any]
) -> ArtifactFinding | None:
    if check.get("status") != "exposed":
        return None
    check_id = check.get("id") or "unknown"
    severity_raw = check.get("severity")
    severity = _SEVERITY_MAP.get(severity_raw, "LOW")
    description = check.get("remediation") or f"rea exposed check: {check_id}"
    evidence: dict[str, Any] = {
        "rea_check_id": check_id,
        "rea_status": check.get("status"),
        "rea_confidence": check.get("confidence"),
        "observation": check.get("observation"),
    }
    locations = check.get("locations") or ()
    if locations:
        evidence["locations"] = locations
    return ArtifactFinding(
        template_id=f"rea.{check_id}",
        severity=severity,
        matched_at=f"rea://{sha256}/{check_id}",
        cwe_ids=_CHECK_CWE.get(check_id, ()),
        description=description,
        evidence=evidence,
    )


class ReaReleaseExposureProvider:
    """Real rea subprocess provider — ships findings per `exposed` check."""

    capability_name: str = "rea.audit_release_exposure"

    def supports(self, kind: ArtifactKind) -> bool:
        return kind in _SUPPORTED_KINDS

    def run_sync(self, blob: IngestedBlob, scan_ctx: object) -> list[ArtifactFinding]:
        """Sync entry — runs an event loop under the hood.

        reNgine stages are called from Celery (sync workers), so provider
        runs are sync. We wrap the async subprocess here.
        """
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                # If we're already inside an event loop (e.g. tests), schedule
                # it on a fresh one. Shouldn't happen in production Celery.
                return asyncio.run_coroutine_threadsafe(
                    self._run_async(blob, scan_ctx), loop
                ).result(timeout=_REA_TIMEOUT_S + 10)
        except RuntimeError:
            pass
        return asyncio.run(self._run_async(blob, scan_ctx))

    # Matches the ArtifactProvider.run protocol; the stage runner may call
    # either `.run` or `.run_sync`.
    run = run_sync

    async def _run_async(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        result = await _invoke_rea(str(blob.path))
        if not result.checks:
            return []
        findings: list[ArtifactFinding] = []
        for check in result.checks:
            finding = _finding_from_check(blob.sha256, check)
            if finding is not None:
                findings.append(finding)
        return findings
