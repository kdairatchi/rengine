"""Ticket 19 — `propose_capability_rerun` for the Investigate agent.

Lets Investigate re-invoke a non-HTTP capability (e.g. `zword_pe_imports`,
`rea_audit_release_exposure`) on the same artifact or a comparison artifact.
Result attaches as fresh `ArtifactFinding` evidence; the evidence ladder
updates the way HTTP replays already do.

Additive on top of `tools.py` — doesn't rewrite the existing PROPOSE_REPLAY
/ PROPOSE_CHECK flow. Wire into `ACTION_TOOLS` with one line when the full
Investigate integration lands.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Callable, Protocol, runtime_checkable


PROPOSE_CAPABILITY_RERUN = "propose_capability_rerun"


class RerunEvidenceLadder(StrEnum):
    """What a rerun says about the original finding."""

    MATCHES_ORIGINAL = "matches_original"
    CONTRADICTS_ORIGINAL = "contradicts_original"
    INCONCLUSIVE = "inconclusive"


# ---------------- Allowlist ----------------

# Operator-authored allowlist of capabilities that are safe to rerun
# without further approval: read-only inspection commands. Destructive /
# write / launch commands are NEVER auto-allowed, even when operator opts
# them in via ticket 11's catalog — they require a per-rerun approval.
SAFE_RERUN_CAPABILITIES: frozenset[str] = frozenset(
    {
        # rea — kind-agnostic + read-only
        "rea_audit_release_exposure",
        "rea_analyze_javascript_application",
        "rea_analyze_web_bundle",
        "rea_compare_static_and_observed_endpoints",
        "rea_inspect_macho",
        "rea_inspect_pe_resources",
        "rea_inspect_go_binary",
        "rea_inspect_rust_binary",
        "rea_decode_android_resources",
        "rea_list_strings",
        "rea_list_names",
        "rea_search_strings",
        # zword — PE/Mach-O/.NET parsers
        "zword_pe_imports",
        "zword_pe_exports",
        "zword_pe_resources",
        "zword_pe_sections",
        "zword_macho_commands",
        "zword_macho_segments",
        "zword_dex_classes",
        "zword_cil_types",
        "zword_strings",
        "zword_inspect",
        "zword_sweep",
    }
)


@dataclass(frozen=True, slots=True)
class CapabilitySpec:
    """What ticket 11's catalog exposes for one capability."""

    name: str
    capability: str  # "read" | "plan" | "write" | "launch"
    destructive: bool


def rerun_permitted(
    spec: CapabilitySpec,
    extra_allowlist: frozenset[str] = frozenset(),
) -> bool:
    """A rerun is auto-permitted only if ALL hold:

    - the capability is read-only or plan-mode (not write/launch)
    - it's not marked destructive
    - its name is in the shipped SAFE_RERUN_CAPABILITIES OR in the
      operator's extra allowlist
    """
    if spec.destructive:
        return False
    if spec.capability not in ("read", "plan"):
        return False
    return spec.name in SAFE_RERUN_CAPABILITIES or spec.name in extra_allowlist


# ---------------- Rerun protocol ----------------


@dataclass(frozen=True, slots=True)
class RerunRequest:
    """What Investigate proposes."""

    capability_name: str
    args: dict[str, Any] = field(default_factory=dict)
    reason: str = ""
    comparison_sha256: str | None = None  # if set, run against a comparison artifact


@dataclass(frozen=True, slots=True)
class RerunResult:
    """What the capability wrapper returned + how it maps to the finding."""

    capability_name: str
    exit_code: int
    stdout: str
    stderr: str
    ladder: RerunEvidenceLadder
    note: str = ""  # one-line operator-facing summary


@runtime_checkable
class CapabilityInvoker(Protocol):
    """Dispatched to ticket 11's wrapper registry at runtime.

    `supports(name)` + `invoke(name, args)` so the service layer
    doesn't hard-depend on the wrapper layout.
    """

    def supports(self, capability_name: str) -> bool: ...

    async def invoke(
        self, capability_name: str, args: dict[str, Any]
    ) -> tuple[int, str, str]: ...


# ---------------- Ladder logic ----------------


@dataclass(frozen=True, slots=True)
class OriginalFindingSummary:
    """Minimal slice of the finding this rerun is checking.

    Contains only the attributes the ladder logic needs — no DB object
    plumbed here so this module stays testable with pure values.
    """

    template_id: str
    binary_sha256: str
    marker_substrings: tuple[str, ...] = ()  # strings whose presence confirms
    marker_absence_confirms: tuple[str, ...] = ()  # strings whose ABSENCE confirms


def classify_rerun(
    original: OriginalFindingSummary,
    rerun_stdout: str,
) -> RerunEvidenceLadder:
    """Does this rerun's output match, contradict, or fail to settle the finding?

    If ANY `marker_substrings` is present → MATCHES_ORIGINAL (the thing we
    claimed exists still exists). If ANY `marker_absence_confirms` is
    present → CONTRADICTS_ORIGINAL (a mitigation that should have been
    off is on, or a bad-pattern string that should have been there is
    gone). Otherwise INCONCLUSIVE.
    """
    text = rerun_stdout or ""
    for marker in original.marker_substrings:
        if marker and marker in text:
            return RerunEvidenceLadder.MATCHES_ORIGINAL
    for marker in original.marker_absence_confirms:
        if marker and marker in text:
            return RerunEvidenceLadder.CONTRADICTS_ORIGINAL
    return RerunEvidenceLadder.INCONCLUSIVE


# ---------------- Service entry point ----------------


async def propose_and_execute(
    request: RerunRequest,
    original: OriginalFindingSummary,
    catalog_lookup: Callable[[str], CapabilitySpec | None],
    invoker: CapabilityInvoker,
    extra_allowlist: frozenset[str] = frozenset(),
) -> RerunResult:
    """High-level: look up capability → permission-check → invoke → classify.

    Raises `PermissionError` if the capability is not in the allowlist; this
    bubbles up as a 403 at the API edge. The caller is responsible for
    persisting the `RerunResult` as a new `VulnEvidence` row.
    """
    spec = catalog_lookup(request.capability_name)
    if spec is None:
        raise PermissionError(
            f"capability {request.capability_name} not in catalog"
        )
    if not rerun_permitted(spec, extra_allowlist):
        raise PermissionError(
            f"capability {request.capability_name} not in rerun allowlist "
            "(destructive / write / launch commands need a per-rerun approval)"
        )
    if not invoker.supports(request.capability_name):
        raise LookupError(
            f"invoker does not expose {request.capability_name}"
        )

    exit_code, stdout, stderr = await invoker.invoke(
        request.capability_name, request.args
    )
    ladder = classify_rerun(original, stdout)
    note = {
        RerunEvidenceLadder.MATCHES_ORIGINAL:
            "rerun confirms original finding",
        RerunEvidenceLadder.CONTRADICTS_ORIGINAL:
            "rerun contradicts original finding — candidate false positive",
        RerunEvidenceLadder.INCONCLUSIVE:
            "rerun did not settle the finding",
    }[ladder]
    return RerunResult(
        capability_name=request.capability_name,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        ladder=ladder,
        note=note,
    )


# ---------------- Agent tool spec ----------------

# Mirrors the shape of _REPLAY_TOOL / _CHECK_TOOL in investigate/tools.py.
# Wiring: add `PROPOSE_CAPABILITY_RERUN` to ACTION_TOOLS and `_RERUN_TOOL`
# to the tool roster the Investigate loop reads.
RERUN_TOOL_SCHEMA: dict[str, Any] = {
    "name": PROPOSE_CAPABILITY_RERUN,
    "description": (
        "Propose that reNgine rerun a named capability wrapper (e.g. "
        "zword_pe_imports, rea_audit_release_exposure) on the same artifact "
        "or a comparison artifact. A person approves if the capability is "
        "not in the auto-allowlist. State why rerunning settles the finding."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "capability_name": {
                "type": "string",
                "description": "The wrapper's MCP tool name, e.g. zword_pe_imports.",
            },
            "args": {
                "type": "object",
                "description": "Args to pass to the wrapper (same shape as its Input).",
            },
            "comparison_sha256": {
                "type": "string",
                "description": (
                    "Optional sha256 of a different Binary to run the rerun "
                    "against (e.g. a previous version of the same vendor binary)."
                ),
            },
            "reason": {
                "type": "string",
                "description": "Why this rerun settles the finding.",
            },
        },
        "required": ["capability_name", "reason"],
    },
}
