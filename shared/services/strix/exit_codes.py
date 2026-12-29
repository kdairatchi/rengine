"""[sidecar-ok: Phase 3b-α pure exit-code mapper for the Strix run provider. Sits beside stages/campaign_analysis/base.py (which exports the EXIT_* numeric constants) by translating an observed Strix exit code into the rengine RunOutcome enum. The constants live in stages/; this module provides the direction MAP → RunOutcome so the runner has one tested function instead of a switch.]

Strix exit-code → RunOutcome mapper.

Phase 3a landed the deterministic exit-code numbers in
stages/campaign_analysis/base.py:

  0 EXIT_CLEAN
  1 EXIT_FINDINGS
  2 EXIT_CONFIG_ERROR
  3 EXIT_BUDGET_EXCEEDED
  4 EXIT_RELIABILITY_FAILURE
  5 EXIT_SCOPE_VIOLATION

Phase 3b-β's runner needs to classify the raw `strix` exit code into
a rengine RunOutcome before updating the StrixRun row. The mapping
differs from Strix's own exit codes (which v1.7.1 docs confirm as
`0` on success, `1` on findings-with-fail-on, `2` on config error)
because:

- Rengine adds `BUDGET_STOP` (3) + `SCOPE_VIOLATION` (5) as its own
  deterministic codes written BY THE RUNNER (not by Strix). When a
  runner-initiated budget stop fires, the runner records exit 3
  itself. When scope_check rejects a target pre-launch, the runner
  records exit 5.
- Strix's "unexpected error" is mapped to `RELIABILITY_FAILURE` (4).

This file is a PURE FUNCTION so Phase 3b-β's runner is a thin shell
around it, and the two mappings flagged `pending_smoke_verification`
can flip to confirmed with a one-line diff once the operator's
supervised smoke window (rows 2.2 + 3 of docs/strix-smoke.md)
observes the actual Strix codes.

Pending smoke verification (operator Phase 3a note):
  - `2 → FINDINGS`: Strix's --fail-on behavior. Hypothesis is that
    exit 2 fires on a critical finding when --fail-on critical is
    passed; needs operator confirmation.
  - `3 → BUDGET_STOP`: Strix's own budget stop behavior. Hypothesis
    from --help "--max-budget stops the run"; needs operator
    confirmation of actual exit code.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class RunOutcome(StrEnum):
    """Rengine-side classification of a Strix run's end state.

    The string values are stable identifiers suitable for persisting
    on `StrixRun.state` (or a future `strix_run_outcome` enum
    column); the ordering matches the deterministic-exit-code ladder
    in stages/campaign_analysis/base.py.
    """

    CLEAN = "clean"
    FINDINGS = "findings"
    CONFIG_ERROR = "config_error"
    BUDGET_STOP = "budget_stop"
    RELIABILITY_FAILURE = "reliability_failure"
    SCOPE_VIOLATION = "scope_violation"


@dataclass(frozen=True, slots=True)
class ExitCodeMapping:
    """One row of the mapping. `pending_smoke_verification` means
    the operator's supervised smoke window must confirm the actual
    Strix exit code; the Phase 3b runner may log this as
    "mapped-unverified" in the audit record."""

    code: int
    outcome: RunOutcome
    pending_smoke_verification: bool = False
    note: str = ""


# Canonical ordering so a reader can see the ladder at a glance.
# Any code not matching a row maps to RELIABILITY_FAILURE.
EXIT_CODE_MAP: tuple[ExitCodeMapping, ...] = (
    ExitCodeMapping(
        code=0,
        outcome=RunOutcome.CLEAN,
        note="observed from Strix --help: '0 on success'",
    ),
    ExitCodeMapping(
        code=1,
        outcome=RunOutcome.FINDINGS,
        note="Strix --fail-on primary path (post-filter to rengine side)",
    ),
    ExitCodeMapping(
        code=2,
        outcome=RunOutcome.CONFIG_ERROR,
        pending_smoke_verification=True,
        note=(
            "Strix --help says '2 on config error'; rengine uses 2 "
            "for its own StrixConfigError. Ambiguity resolved by "
            "the smoke window."
        ),
    ),
    ExitCodeMapping(
        code=3,
        outcome=RunOutcome.BUDGET_STOP,
        pending_smoke_verification=True,
        note=(
            "Rengine's runner writes 3 on budget stop; Strix's own "
            "exit code when --max-budget triggers is TBD until the "
            "smoke window confirms."
        ),
    ),
    ExitCodeMapping(
        code=4,
        outcome=RunOutcome.RELIABILITY_FAILURE,
        note="catch-all for OS-level / container / process failures",
    ),
    ExitCodeMapping(
        code=5,
        outcome=RunOutcome.SCOPE_VIOLATION,
        note=(
            "Rengine pre-launch scope guard writes 5; Strix itself "
            "never emits 5 in current docs"
        ),
    ),
)


# Fast O(1) lookup — build once at import.
_BY_CODE: dict[int, ExitCodeMapping] = {m.code: m for m in EXIT_CODE_MAP}


def validate_exit_code(code: int) -> ExitCodeMapping:
    """Map a raw integer exit code to a rengine RunOutcome.

    Any code not in `EXIT_CODE_MAP` returns a synthesized mapping
    with `RELIABILITY_FAILURE` and a note pointing the operator at
    the audit log. This matches the Phase 3a `EXIT_RELIABILITY_FAILURE`
    semantics — the runner never crashes on a surprise code, it
    classifies it and keeps the StrixRun row updateable.
    """
    hit = _BY_CODE.get(code)
    if hit is not None:
        return hit
    return ExitCodeMapping(
        code=code,
        outcome=RunOutcome.RELIABILITY_FAILURE,
        note=(
            f"unmapped exit code {code}; check audit.jsonl for the "
            "container stderr tail and strix_runs/<name>/ for any "
            "transcript fragment"
        ),
    )


__all__ = [
    "EXIT_CODE_MAP",
    "ExitCodeMapping",
    "RunOutcome",
    "validate_exit_code",
]
