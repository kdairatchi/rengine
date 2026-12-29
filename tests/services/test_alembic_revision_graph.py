"""Real alembic DAG test.

Ensures the alembic revision graph is well-formed:

  1. No cycles — alembic.script.ScriptDirectory.get_heads() returns
     cleanly (it raises CycleDetected when any two revision files
     share a revision_id with different down_revision parents).
  2. No duplicate revision_ids — every `revision = "<id>"` across
     every file is unique.
  3. Head count matches expectations — kda/main carries two heads
     (f2a3b4c5d6e7 and fcdba09f7d40) that Phase 1's merge revision
     joins. If this number changes, that merge revision must be
     updated.

Why this test exists:
  Before the fix(alembic) collision resolution, a static test
  parsed `revision = "..."` lines from each file and asserted
  "exactly one line per id." It passed — because *parsing* the
  files doesn't notice that TWO files claimed the same id with
  DIFFERENT down_revisions. The real cycle only shows up when the
  DAG is walked. This test walks the DAG.

Test requires alembic + sqlmodel + the fork's model deps installed
(sqlmodel, cryptography, redis, structlog, regex, pydantic,
sqlalchemy, ...). Skipped under an environment that can't import
alembic.script.ScriptDirectory — the CI pins Python 3.12 with those
deps (Phase 7-04).
"""

from __future__ import annotations

import os
import unittest
from pathlib import Path


try:
    import alembic  # noqa: F401
    from alembic.config import Config
    from alembic.script import ScriptDirectory

    HAS_ALEMBIC = True
except ImportError:
    HAS_ALEMBIC = False


_FORK_ROOT = Path(__file__).resolve().parents[2]


class UnknownBranchState(AssertionError):
    """Raised when the branch doesn't match any known migration
    state. Fail-closed is deliberate — a silent fallback would let
    a future regression to two heads on strix-phase-2 pass green."""


def _detect_expected_heads() -> frozenset[str]:
    """Return the set of revision ids this BRANCH expects as heads.

    The expected head set is branch-dependent:

      - kda/fix-alembic (collision resolution alone, no merge yet):
        the two parallel leaves of fork main are the heads
        ({f2a3b4c5d6e7, fcdba09f7d40}).
      - kda/strix-phase-1 (rebased on fix-alembic, Phase 1 merge
        has landed and is itself the terminal node): one head
        ({e0f1a2b3c4d5}).
      - kda/strix-phase-2 (rebased on fix-alembic, Phase 2 view_port
        migration is on top of Phase 1's chain): one head
        ({2eebd071892a}).

    Fail-closed semantics (per operator Phase 2.4 review):
    if the branch state matches none of the known patterns, raise
    UnknownBranchState so a future regression surfaces as a red
    test, not a silent default. When a future migration lands,
    this is the ONE place to update.
    """
    versions_dir = _FORK_ROOT / "alembic" / "versions"
    strixrun_numeric_file = (
        versions_dir / "2026_12_29_59d3eedd3a7e_strixrun_cost_cols_numeric.py"
    )
    provider_findings_file = (
        versions_dir / "2026_12_29_c1673f5d0f83_provider_findings_table.py"
    )
    view_port_file = (
        versions_dir / "2026_12_29_2eebd071892a_strix_run_view_port.py"
    )
    merge_file = (
        versions_dir / "2026_12_29_e0f1a2b3c4d5_strix_phase_1_schema.py"
    )
    ledger_file = (
        versions_dir / "2026_12_29_f1a2b3c4d5e6_ai_ledger_guardrails.py"
    )

    # Determine the furthest head file that's present.
    has_strixrun_numeric = strixrun_numeric_file.exists()
    has_provider_findings = provider_findings_file.exists()
    has_view_port = view_port_file.exists()
    has_ledger = ledger_file.exists()
    has_merge = merge_file.exists()

    if (
        has_strixrun_numeric
        and has_provider_findings
        and has_view_port
        and has_ledger
        and has_merge
    ):
        return frozenset({"59d3eedd3a7e"})
    if (
        has_provider_findings
        and has_view_port
        and has_ledger
        and has_merge
        and not has_strixrun_numeric
    ):
        return frozenset({"c1673f5d0f83"})
    if (
        has_view_port
        and has_ledger
        and has_merge
        and not has_provider_findings
    ):
        return frozenset({"2eebd071892a"})
    if has_merge and has_ledger and not has_view_port:
        return frozenset({"f1a2b3c4d5e6"})
    if has_merge and not has_ledger:
        return frozenset({"e0f1a2b3c4d5"})
    if not has_merge and not has_ledger and not has_view_port:
        return frozenset({"f2a3b4c5d6e7", "fcdba09f7d40"})

    raise UnknownBranchState(
        "alembic revision graph: branch state does not match any "
        "known pattern (merge={}, ledger={}, view_port={}, "
        "provider_findings={}, strixrun_numeric={}). If a new "
        "migration landed, add its expected head to "
        "_detect_expected_heads() in this file.".format(
            has_merge,
            has_ledger,
            has_view_port,
            has_provider_findings,
            has_strixrun_numeric,
        )
    )


EXPECTED_HEADS = _detect_expected_heads()


@unittest.skipUnless(HAS_ALEMBIC, "alembic not installed in this env")
class AlembicRevisionGraph(unittest.TestCase):
    def setUp(self):
        # Minimal env the fork's alembic.ini needs to construct a
        # ScriptDirectory. We don't connect to any DB; we only parse
        # the script repository.
        os.environ.setdefault("POSTGRES_USER", "x")
        os.environ.setdefault("POSTGRES_PASSWORD", "x")
        os.environ.setdefault("POSTGRES_DB", "x")
        os.environ.setdefault("POSTGRES_HOST", "localhost")
        os.environ.setdefault("POSTGRES_PORT", "5432")
        os.environ.setdefault(
            "FERNET_KEY",
            # A static key so FERNET_KEY validation passes in config load;
            # never used to encrypt/decrypt in this test.
            "x" * 32 + "=",
        )
        self.cfg = Config(str(_FORK_ROOT / "alembic.ini"))
        # Config inside alembic/env.py would import shared.models,
        # which only needs sqlmodel for metadata collection. We don't
        # run env.py here — ScriptDirectory operates on the revision
        # files directly.

    def test_no_cycle_in_revision_graph(self):
        """ScriptDirectory.get_heads() raises CycleDetected when
        two revision files share an id with different down_revisions.
        Our fix(alembic) is correct iff this call succeeds."""
        script = ScriptDirectory.from_config(self.cfg)
        heads = script.get_heads()
        # If this doesn't raise, the DAG is acyclic.
        self.assertIsInstance(heads, (list, tuple))

    def test_no_duplicate_revision_ids(self):
        """Every revision_id appears in exactly one file."""
        versions_dir = _FORK_ROOT / "alembic" / "versions"
        seen: dict[str, Path] = {}
        duplicates: list[tuple[str, Path, Path]] = []
        import re as _re

        pat = _re.compile(r'^revision(?::\s*str)?\s*=\s*"([a-f0-9]{12})"', _re.M)
        for py in sorted(versions_dir.glob("*.py")):
            text = py.read_text(encoding="utf-8")
            for m in pat.finditer(text):
                rev = m.group(1)
                if rev in seen:
                    duplicates.append((rev, seen[rev], py))
                else:
                    seen[rev] = py
        self.assertEqual(
            duplicates,
            [],
            msg=(
                "Duplicate revision_ids found — fix(alembic) regression. "
                f"Offenders: {duplicates!r}"
            ),
        )

    def test_head_set_matches_expectation(self):
        """The branch under test must have exactly the heads that
        `_detect_expected_heads()` predicts for it:

          - fix(alembic) alone → 2 heads (parallel pre-merge leaves)
          - fix(alembic) + Phase 1 merge rebased on it → 1 head
            (the merge revision's id)

        A third head appearing is a regression; a different id is
        a regression; wrong *count* is a regression.
        """
        script = ScriptDirectory.from_config(self.cfg)
        heads = set(script.get_heads())
        self.assertEqual(
            heads,
            set(EXPECTED_HEADS),
            msg=(
                f"Expected heads {set(EXPECTED_HEADS)!r}, got {heads!r}. "
                "If a new branch of migrations is intended, update "
                "_detect_expected_heads() in this test; if Phase 1's "
                "merge revision is on this branch its down_revision "
                "tuple must also name exactly the pre-merge heads."
            ),
        )

    def test_container_metrics_citer_repoint(self):
        """container_metrics_and_template_sources was ambiguously
        citing c7d8e9f0a1b2 before fix(alembic) — that id identified
        TWO files (drop_per_row_cascades Nov 8 and
        scanner_marketplace_and_toggles Dec 28). The fix repointed
        it to 577d2f2c88a8 (the renamed scanner_marketplace) on
        semantic grounds: container_metrics is Dec 28 marketplace
        infra, not Nov 8 cascade cleanup.

        This assertion locks that repoint so a future file
        regeneration (`alembic revision` with `--autogenerate` or
        a bulk touch) can't silently restore the old c7d8e9f0a1b2
        pointer.
        """
        target = (
            _FORK_ROOT
            / "alembic/versions"
            / "2026_12_28_d9e0f1a2b3c4_container_metrics_and_template_sources.py"
        )
        text = target.read_text(encoding="utf-8")
        import re as _re

        m = _re.search(
            r'^down_revision\s*=\s*"([a-f0-9]{12})"', text, _re.M
        )
        self.assertIsNotNone(
            m, "container_metrics down_revision not found"
        )
        self.assertEqual(
            m.group(1),
            "577d2f2c88a8",
            msg=(
                "container_metrics_and_template_sources must cite "
                "577d2f2c88a8 (renamed scanner_marketplace_and_toggles), "
                "NOT the old c7d8e9f0a1b2 — that id now unambiguously "
                "names drop_per_row_cascades (Nov 8), a different "
                "subsystem."
            ),
        )


if __name__ == "__main__":
    unittest.main()
