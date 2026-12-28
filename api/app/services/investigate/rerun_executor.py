"""Ticket 19b — worker-side execution of approved capability_rerun plans.

Flow:
  1. Plan APPROVED → Celery task fires `execute_capability_rerun(plan_id)`
  2. Loader: fetch plan + originating Vulnerability + its Binary blob
  3. Permission re-check: `rerun_permitted(spec, extra_allowlist)` — same
     gate the agent's proposal already passed, re-run at execution time
     because policy may have changed between proposal and approval
  4. Dispatcher: `CapabilityDispatcher.invoke(name, args)` subprocess-exec's
     the matching rea/zword wrapper against the blob path
  5. Classifier: `capability_rerun.classify_rerun(original_summary, stdout)`
  6. Persister: write a new `ArtifactFinding` evidence row; update the
     originating Vulnerability's `evidence_ladder` field

Pure Python, no Celery import at module level — the worker wires Celery.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.services.investigate.capability_rerun import (
    CapabilityInvoker,
    CapabilitySpec,
    OriginalFindingSummary,
    RerunEvidenceLadder,
    RerunRequest,
    RerunResult,
    classify_rerun,
    propose_and_execute,
)

logger = logging.getLogger(__name__)


# Mapping: capability name → (binary_name, subcommand, timeout_s).
# Expanded whenever a new wrapper is proven. Capabilities not in this
# table can still be proposed by the agent, but execute_capability_rerun
# refuses them (safer than guessing an invocation shape).
_WRAPPER_INVOCATIONS: dict[str, tuple[str, tuple[str, ...], int]] = {
    # rea capabilities — real integration (ticket 12)
    "rea_audit_release_exposure": (
        "rea",
        ("audit-release-exposure",),
        180,
    ),
    "rea_analyze_javascript_application": (
        "rea",
        ("analyze-javascript-application",),
        300,
    ),
    "rea_inspect_macho": ("rea", ("inspect-macho",), 60),
    "rea_inspect_pe_resources": ("rea", ("inspect-pe-resources",), 60),
    "rea_inspect_go_binary": ("rea", ("inspect-go-binary",), 120),
    "rea_inspect_rust_binary": ("rea", ("inspect-rust-binary",), 120),
    "rea_list_strings": ("rea", ("list-strings",), 60),
    "rea_search_strings": ("rea", ("search-strings",), 60),
    # zword capabilities — operator ships the binary
    "zword_pe_imports": ("zword", ("pe", "imports"), 60),
    "zword_pe_exports": ("zword", ("pe", "exports"), 60),
    "zword_pe_sections": ("zword", ("pe", "sections"), 60),
    "zword_macho_commands": ("zword", ("macho", "commands"), 60),
    "zword_strings": ("zword", ("strings",), 60),
    "zword_inspect": ("zword", ("inspect",), 60),
}


# Canonical marker sets per rea/zword output format. Lets `classify_rerun`
# decide MATCHES / CONTRADICTS from the original finding's template_id.
# Extensible — each new rea finding type gets one entry.
# Markers must be *mutually exclusive*: a MATCHES marker should not be a
# substring that also appears in a CONTRADICTS rerun. `classify_rerun`
# returns the first match, so a shared substring would flip the ladder
# the wrong way. Keep each marker as narrow as possible — a status token
# alone, not an id+status pair.
_FINDING_MARKERS: dict[str, dict[str, tuple[str, ...]]] = {
    # rea emits tight JSON (no space after colon); markers must match that.
    "fork.elf.pie_disabled": {
        "present": ('"status":"exposed"',),
        "absence_confirms": ('"status":"not_observed"',),
    },
    "fork.elf.stack_canary_disabled": {
        "present": ("canary: off",),
        "absence_confirms": ("canary: on",),
    },
    "fork.elf.nx_disabled": {
        "present": ("nx: off",),
        "absence_confirms": ("nx: on",),
    },
    "rea.native.hardening": {
        "present": ('"status":"exposed"',),
        "absence_confirms": ('"status":"not_observed"', "no_exposure_observed"),
    },
    "rea.native.debug_companions": {
        "present": ('"status":"exposed"',),
        "absence_confirms": ('"status":"not_observed"',),
    },
    "fork.secrets.github_personal_token": {
        "present": ("ghp_",),
        "absence_confirms": (),
    },
    "fork.secrets.aws_access_key_id": {
        "present": ("AKIA", "ASIA"),
        "absence_confirms": (),
    },
}


@dataclass(frozen=True, slots=True)
class RerunExecutionResult:
    """What the persister writes alongside the new evidence row."""

    plan_id: str
    original_template_id: str
    capability_name: str
    ladder: RerunEvidenceLadder
    exit_code: int
    note: str
    stdout_snippet: str


class SubprocessCapabilityInvoker(CapabilityInvoker):
    """Real `CapabilityInvoker` — spawns the mapped binary via asyncio.

    Returns (exit_code, stdout, stderr). No shell interpolation; all
    arguments pass through `asyncio.create_subprocess_exec`'s list argv.
    """

    def __init__(self, blob_path: str) -> None:
        self._blob_path = blob_path

    def supports(self, capability_name: str) -> bool:
        if capability_name not in _WRAPPER_INVOCATIONS:
            return False
        binary, _, _ = _WRAPPER_INVOCATIONS[capability_name]
        return shutil.which(binary) is not None

    async def invoke(
        self, capability_name: str, args: dict[str, Any]
    ) -> tuple[int, str, str]:
        if capability_name not in _WRAPPER_INVOCATIONS:
            raise LookupError(f"no wrapper mapping for {capability_name}")
        binary, subcommand, timeout_s = _WRAPPER_INVOCATIONS[capability_name]
        bin_path = shutil.which(binary)
        if not bin_path:
            raise LookupError(f"{binary} not installed on worker image")

        # rea/zword common contract: first positional arg after subcommand is
        # the path; emit JSON when supported so the classifier has a stable
        # format to parse. Flags are appended only for rea.
        argv = [bin_path, *subcommand, self._blob_path]
        if binary == "rea":
            argv += ["--format", "json", "--no-retain"]

        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout_s
            )
        except (asyncio.TimeoutError, TimeoutError):
            return 124, "", f"{binary} {' '.join(subcommand)} timed out"
        return (
            proc.returncode if proc.returncode is not None else -1,
            stdout.decode(errors="replace"),
            stderr.decode(errors="replace"),
        )


def summary_from_template(template_id: str, binary_sha256: str) -> OriginalFindingSummary:
    """Build an `OriginalFindingSummary` for `classify_rerun` to use.

    Falls back to empty markers (ladder = INCONCLUSIVE) when the template
    is unknown — the rerun still runs and its output is persisted, just
    without automated matches/contradicts classification.
    """
    markers = _FINDING_MARKERS.get(template_id, {})
    return OriginalFindingSummary(
        template_id=template_id,
        binary_sha256=binary_sha256,
        marker_substrings=tuple(markers.get("present", ())),
        marker_absence_confirms=tuple(markers.get("absence_confirms", ())),
    )


def catalog_lookup(capability_name: str) -> CapabilitySpec | None:
    """Catalog lookup for the shipped wrapper set.

    Every wrapper in `_WRAPPER_INVOCATIONS` is a read-only capability.
    Operator-registered custom capabilities would add more via the
    ticket-11 Capability DB model (not shipped yet).
    """
    if capability_name not in _WRAPPER_INVOCATIONS:
        return None
    return CapabilitySpec(
        name=capability_name,
        capability="read",
        destructive=False,
    )


async def execute_capability_rerun(
    *,
    plan_id: str,
    capability_name: str,
    original_template_id: str,
    binary_sha256: str,
    binary_blob_path: str,
    comparison_sha256: str | None = None,
    extra_allowlist: frozenset[str] = frozenset(),
) -> RerunExecutionResult:
    """End-to-end execution for one approved rerun plan.

    Caller (Celery task) persists the resulting evidence row + updates
    the originating Vulnerability's `evidence_ladder`. This function
    does pure execution — no DB writes — so it is unit-testable in
    isolation with a fake invoker.

    Raises `PermissionError` on allowlist violation (worker should move
    the plan to REFUSED). Raises `LookupError` on unknown capability
    (worker should move the plan to REFUSED with a different reason).
    """
    if not Path(binary_blob_path).exists():
        raise FileNotFoundError(f"binary blob not readable: {binary_blob_path}")

    request = RerunRequest(
        capability_name=capability_name,
        args={"target": binary_sha256},
        reason=f"rerun of {original_template_id} on blob {binary_sha256[:12]}",
        comparison_sha256=comparison_sha256,
    )
    original = summary_from_template(original_template_id, binary_sha256)
    invoker = SubprocessCapabilityInvoker(binary_blob_path)

    rerun = await propose_and_execute(
        request=request,
        original=original,
        catalog_lookup=catalog_lookup,
        invoker=invoker,
        extra_allowlist=extra_allowlist,
    )

    return RerunExecutionResult(
        plan_id=plan_id,
        original_template_id=original_template_id,
        capability_name=capability_name,
        ladder=rerun.ladder,
        exit_code=rerun.exit_code,
        note=rerun.note,
        stdout_snippet=rerun.stdout[:2000],
    )
