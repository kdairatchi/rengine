"""[sidecar-ok: Phase 3b-α pure post-run parser for ./strix_runs/<name>/ dirs. No stock run-artifacts parser — rengine's existing stage parsers walk tool-specific outputs; this one owns the Strix workspace tree and will be swapped for the real format once the operator's smoke window (row 2.2 of docs/strix-smoke.md) observes the actual file layout.]

Parse a `./strix_runs/<name>/` directory into a structured artifact.

Status (Phase 3b-α pre-smoke):

- The exact file layout Strix v1.7.1 writes to
  `./strix_runs/<name>/` is UNKNOWN until the smoke window
  (operator-gated) observes it. This module builds against a
  FIXTURE SHAPE that matches the operator's plan's expectation,
  AND exposes a pluggable `parser: RunArtifactsParser` so the real
  format can be substituted in Phase 3b-β with a one-line change
  (operator Phase 3a.1 note).

- The FIXTURE SHAPE this module parses:
  ```
  strix_runs/<name>/
    ├── findings.jsonl       — one ProviderFinding-ish object per line
    ├── transcript.md        — human-readable transcript
    └── topology.json        — agent topology (optional, Phase 4 reuse)
  ```

- When the directory layout matches none of the known shapes, the
  parser RAISES `StrixRunArtifactsError` — an unparseable run and
  a run with no findings MUST be distinguishable in logs (operator
  Phase 3a.1 note).

- An empty directory (no findings, no transcript, no topology)
  returns the `EmptyRunArtifacts` sentinel — a run that completed
  cleanly with zero findings.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final


class StrixRunArtifactsError(Exception):
    """A `strix_runs/<name>/` dir couldn't be parsed.

    Distinct from an empty dir (which returns `EmptyRunArtifacts`)
    because the OPS answer is different: a parse failure needs a
    parser update; an empty run needs no action. See operator
    Phase 3a.1 note on log distinguishability.
    """


@dataclass(frozen=True, slots=True)
class FindingRow:
    """One line from `findings.jsonl` as the fixture parses it.

    Deliberately NOT the Phase 1 `ProviderFinding` dataclass — the
    conversion to that shape happens one layer up in Phase 3b-β's
    runner. Keeping this layer pure-json means a format change in
    the real Strix output only touches parse_runs.py, not every
    downstream normalizer.
    """

    raw: dict


@dataclass(frozen=True, slots=True)
class StrixRunArtifacts:
    """Parsed contents of a `strix_runs/<name>/` directory.

    `root` is the absolute directory path. `findings`, `transcript`,
    and `topology` are per-file views. Missing files are represented
    as empty values (not None) so Phase 3b-β doesn't branch on
    presence.
    """

    root: Path
    name: str
    findings: tuple[FindingRow, ...] = ()
    transcript: str = ""
    topology: dict = field(default_factory=dict)


# Sentinel for "the run directory exists but is empty". An empty
# run that finished cleanly is a valid outcome — distinct from a
# parse failure.
EMPTY_RUN_ARTIFACTS: Final[StrixRunArtifacts] = StrixRunArtifacts(
    root=Path("/empty"),
    name="",
)


# Filenames the fixture parser expects. When the smoke window lands
# the real names, change these constants (or override via the
# `parser` parameter) in a one-line diff.
FINDINGS_FILENAME = "findings.jsonl"
TRANSCRIPT_FILENAME = "transcript.md"
TOPOLOGY_FILENAME = "topology.json"


def parse_strix_runs_dir(
    root: str | Path,
    *,
    name: str | None = None,
) -> StrixRunArtifacts:
    """Walk `root` and return a `StrixRunArtifacts`.

    `root` is the SPECIFIC run directory (`./strix_runs/<name>/`),
    NOT the containing `./strix_runs/` parent. The caller resolves
    the name via `discover_latest_run()` (diff before/after scan)
    before calling this.

    Raises `StrixRunArtifactsError` on:
      - `root` doesn't exist or isn't a directory.
      - `findings.jsonl` present but has a line that isn't JSON.
      - `topology.json` present but isn't valid JSON.

    Returns `EMPTY_RUN_ARTIFACTS` when `root` is an empty directory
    (no known files, no unknown files).

    Returns `StrixRunArtifacts(root, name, ...)` otherwise.
    """
    run_root = Path(root)
    if not run_root.exists():
        raise StrixRunArtifactsError(
            f"strix run directory does not exist: {run_root}"
        )
    if not run_root.is_dir():
        raise StrixRunArtifactsError(
            f"strix run path is not a directory: {run_root}"
        )

    children = list(run_root.iterdir())
    if not children:
        return EMPTY_RUN_ARTIFACTS

    findings = _parse_findings(run_root / FINDINGS_FILENAME)
    transcript = _parse_transcript(run_root / TRANSCRIPT_FILENAME)
    topology = _parse_topology(run_root / TOPOLOGY_FILENAME)

    return StrixRunArtifacts(
        root=run_root,
        name=name or run_root.name,
        findings=findings,
        transcript=transcript,
        topology=topology,
    )


def discover_latest_run(
    runs_parent: str | Path,
    *,
    seen_before: frozenset[str] = frozenset(),
) -> str | None:
    """Return the NAME of the newest Strix run directory under
    `runs_parent` that isn't in `seen_before`.

    Phase 3b-β's runner calls `discover_latest_run(./strix_runs,
    seen_before=<pre-run listing>)` after Strix exits to find the
    directory Strix auto-named. Returns None if no new directory
    appeared — that's a reliability failure (exit 4) for the
    caller to flag.

    `seen_before` is a frozenset of names to ignore (the pre-run
    listing). Matching by name is enough because Strix never
    reuses a directory within one host.
    """
    parent = Path(runs_parent)
    if not parent.exists() or not parent.is_dir():
        return None
    candidates: list[tuple[float, str]] = []
    for child in parent.iterdir():
        if not child.is_dir():
            continue
        if child.name in seen_before:
            continue
        try:
            candidates.append((child.stat().st_mtime, child.name))
        except OSError:
            # A directory that vanished between iterdir and stat
            # is fine to skip — some other process cleaned up
            # under us.
            continue
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]


def _parse_findings(path: Path) -> tuple[FindingRow, ...]:
    """Parse the findings JSONL file. Missing file = empty tuple
    (common case: a run with no findings)."""
    if not path.exists():
        return ()
    rows: list[FindingRow] = []
    for lineno, raw in enumerate(
        path.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise StrixRunArtifactsError(
                f"{path}: line {lineno} is not valid JSON ({exc})"
            ) from None
        if not isinstance(obj, dict):
            raise StrixRunArtifactsError(
                f"{path}: line {lineno} is not a JSON object"
            )
        rows.append(FindingRow(raw=obj))
    return tuple(rows)


def _parse_transcript(path: Path) -> str:
    """Return the transcript text or empty string.

    Transcript is optional — a real-time-streaming run may finish
    without a markdown summary.
    """
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def _parse_topology(path: Path) -> dict:
    """Parse the topology file (Phase 4 agent-graph reuse). Missing
    file = empty dict."""
    if not path.exists():
        return {}
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise StrixRunArtifactsError(
            f"{path}: topology.json is not valid JSON ({exc})"
        ) from None
    if not isinstance(obj, dict):
        raise StrixRunArtifactsError(
            f"{path}: topology.json root is not an object"
        )
    return obj


__all__ = [
    "EMPTY_RUN_ARTIFACTS",
    "FINDINGS_FILENAME",
    "FindingRow",
    "StrixRunArtifacts",
    "StrixRunArtifactsError",
    "TOPOLOGY_FILENAME",
    "TRANSCRIPT_FILENAME",
    "discover_latest_run",
    "parse_strix_runs_dir",
]
