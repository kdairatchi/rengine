"""[sidecar-ok: Phase 2 .strixignore reader — PRE-MOUNT COPY FILTER. Strix CLI has no --exclude flag and no evidence it reads .strixignore natively (operator review 2026-12-29). This module feeds the Phase 3 source-copy step so excluded files never land in the mount; mirrors how Vulnhuntr's runner filters its extracted copy. NOT wired to any Strix CLI flag.]

Read a `.strixignore` file for the Strix-run pre-mount copy filter.

**Purpose**: Phase 3's runner extracts source into a scratch copy
(so the original blob store stays untouched — see docs/strix-cli-v1.8.md
§13.6), then DELETES files matching these patterns from the copy
before `-t <scratch-dir>` is passed to Strix. Strix never sees the
patterns themselves; it sees the narrower tree.

**Why it lives beside scope.py, not inside vulnhuntr_runner.py**:
Vulnhuntr's `_apply_include_exclude_filters` handles a single .py
tree. Strix targets are heterogeneous (code, OpenAPI specs, Postman
dumps), so the glob set + walk strategy differ. Shared pattern,
separate call sites.

**Syntax (matches .gitignore convention)**:
  - One pattern per line.
  - Blank lines ignored.
  - Lines starting with `#` ignored.
  - Leading/trailing whitespace stripped.
  - Patterns themselves are returned verbatim; glob semantics are
    applied by the caller (same pattern as Vulnhuntr's loader).

If the Phase 0 smoke run discovers Strix DOES respect `.strixignore`
natively (unlikely given the --help surface), we can keep both paths
— the copy-filter always runs, and we additionally pass the file via
`--config`. Default remains copy-filter.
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
