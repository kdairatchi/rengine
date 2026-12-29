"""[sidecar-ok: Phase 2 .strixignore reader for the Strix run-provider. Mirrors the shape of stages/artifact_analysis/providers/vulnhuntr_runner._read_vulnhuntrignore but Strix targets are a mix of local paths and URLs — we can't reuse the Vulnhuntr function directly without pulling that whole module in. Kept small and standalone.]

Read a `.strixignore` file next to a Strix target — same syntax as
`.vulnhuntrignore` / `.gitignore`.

Phase 0 checklist item 5 asks whether Strix itself supports path
exclusions through a `.strixignore` or config block. Until we know
the answer (one of the two remaining smoke tasks), rengine's loader
reads the file on this side and either (a) filters the extracted
local-path target tree before the mount or (b) passes Strix the
narrower target list. Both paths get the same parser.

Syntax (matches .gitignore convention):
  - One pattern per line.
  - Blank lines ignored.
  - Lines starting with `#` ignored.
  - Leading/trailing whitespace stripped.
  - Patterns themselves are returned verbatim; glob semantics are
    applied by the caller (same pattern as Vulnhuntr's loader).
"""

from __future__ import annotations

from pathlib import Path


STRIXIGNORE_FILENAME = ".strixignore"


def read_strixignore(root: Path) -> tuple[str, ...]:
    """Read `.strixignore` from `root`.

    Returns a tuple of patterns. Missing file → empty tuple. Empty
    file → empty tuple. A caller that wants to append DEFAULTS does
    so after the merge, never inside this function — that way the
    "operator wrote exactly this list" case stays predictable.
    """
    path = root / STRIXIGNORE_FILENAME
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ()
    except OSError:
        # Permissions or a weird mount — treat the same as missing;
        # noisy to raise for a feature that is purely additive.
        return ()

    patterns: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            continue
        patterns.append(stripped)
    return tuple(patterns)


__all__ = ["STRIXIGNORE_FILENAME", "read_strixignore"]
