"""Ticket 50-04 — Vulnhuntr runner.

Parser tests against the EXACT output shape vulnhuntr.__main__
.print_readable emits (looked up by reading vulnhuntr 0.1.0
source — not inferred from memory). Each Response record is 6
`<field>:` blocks separated by 40 dashes; records are concatenated
after `Analyzing <py_file>` headers.
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "api"), str(ROOT / "worker")]


RULER = "-" * 40


def _make_record(
    *,
    scratchpad: str = "walked the call graph",
    analysis: str = "user input flows to open() without a check",
    poc: str = "curl -F 'f=../../etc/passwd'",
    confidence: int = 8,
    vulns: list[str] | None = None,
    context_code: list[str] | None = None,
) -> str:
    """Build one print_readable record with exact spacing: label
    then value lines indented by 2 spaces, 40-dash ruler between."""
    vulns = vulns if vulns is not None else ["LFI"]
    context_code = context_code if context_code is not None else []

    def _indent(text: str) -> str:
        return "\n".join(f"  {ln}" for ln in text.split("\n"))

    def _list_block(items: list[str]) -> str:
        return "\n".join(f"  - {i}" for i in items) if items else ""

    blocks = [
        f"scratchpad:\n{_indent(scratchpad)}",
        f"analysis:\n{_indent(analysis)}",
        f"poc:\n{_indent(poc)}",
        f"confidence_score:\n  {confidence}",
        f"vulnerability_types:\n{_list_block(vulns)}",
        f"context_code:\n{_list_block(context_code)}",
    ]
    # 40-dash ruler after each block + blank line (matches print_readable).
    return "\n".join(f"{b}\n{RULER}\n" for b in blocks)


class OutputParserSingleRecord(unittest.TestCase):
    def test_single_response_one_finding(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        rec = _make_record(
            analysis="path.join(root, request.args['f']) opens arbitrary files",
            poc="GET /?f=../../etc/passwd",
            confidence=9,
            vulns=["LFI", "AFO"],
        )
        stdout = f"\nAnalyzing src/handlers/file.py\n{RULER}\n\n{rec}"
        findings = _parse_vulnhuntr_output(
            stdout, capability="ai.vulnhuntr", blob_sha256="abc123"
        )
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f["capability_name"], "ai.vulnhuntr")
        self.assertEqual(f["category"], "ai.vulnhuntr.afo_lfi")
        self.assertIn("path.join", f["message"])
        self.assertIn("poc:", f["message"])
        self.assertEqual(
            sorted(f["metadata"]["vulnerability_types"]), ["AFO", "LFI"]
        )
        self.assertEqual(f["metadata"]["confidence_score"], 9)
        self.assertEqual(f["severity"], "high")
        self.assertEqual(f["metadata"]["file_hint"], "src/handlers/file.py")
        self.assertEqual(len(f["fingerprint"]), 16)

    def test_no_analysis_and_no_poc_dropped(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        rec = _make_record(analysis="", poc="", confidence=1, vulns=[])
        stdout = f"\nAnalyzing src/x.py\n{RULER}\n\n{rec}"
        self.assertEqual(
            _parse_vulnhuntr_output(stdout, capability="c", blob_sha256="s"),
            [],
        )


class OutputParserMultiRecord(unittest.TestCase):
    """Vulnhuntr runs through many files per invocation; each file
    starts with its own `Analyzing <file>` header. Multiple records
    before the next header are from secondary analysis passes on the
    same file."""

    def test_two_files_two_findings(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        a = _make_record(
            analysis="SSRF: urlopen(user)",
            confidence=7,
            vulns=["SSRF"],
        )
        b = _make_record(
            analysis="RCE: subprocess.run(shell=True)",
            confidence=10,
            vulns=["RCE"],
        )
        stdout = (
            f"\nAnalyzing src/net.py\n{RULER}\n\n{a}"
            f"\nAnalyzing src/shell.py\n{RULER}\n\n{b}"
        )
        findings = _parse_vulnhuntr_output(
            stdout, capability="c", blob_sha256="s"
        )
        self.assertEqual(len(findings), 2)
        self.assertEqual(findings[0]["metadata"]["file_hint"], "src/net.py")
        self.assertEqual(findings[1]["metadata"]["file_hint"], "src/shell.py")
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertEqual(findings[1]["severity"], "high")

    def test_two_passes_same_file(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        a = _make_record(analysis="initial LFI", vulns=["LFI"], confidence=6)
        b = _make_record(
            analysis="confirmed with second trace", vulns=["LFI"], confidence=8
        )
        stdout = f"\nAnalyzing x.py\n{RULER}\n\n{a}{b}"
        findings = _parse_vulnhuntr_output(
            stdout, capability="c", blob_sha256="s"
        )
        self.assertEqual(len(findings), 2)
        # Same file_hint across both records.
        self.assertEqual(findings[0]["metadata"]["file_hint"], "x.py")
        self.assertEqual(findings[1]["metadata"]["file_hint"], "x.py")


class OutputParserSinglePath(unittest.TestCase):
    """With -a <path>, Vulnhuntr skips the `Analyzing` header and
    dumps one record straight. Parser must still emit a finding."""

    def test_single_record_no_header(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        rec = _make_record(analysis="idor", vulns=["IDOR"], confidence=5)
        findings = _parse_vulnhuntr_output(
            rec, capability="c", blob_sha256="s"
        )
        self.assertEqual(len(findings), 1)
        self.assertIsNone(findings[0]["metadata"]["file_hint"])


class ConfidenceSeverityMapping(unittest.TestCase):
    """0-10 vulnhuntr confidence score → severity bucket."""

    def test_buckets(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _severity_from_score,
        )

        for score, want in [
            (10, "high"), (8, "high"),
            (7, "medium"), (5, "medium"),
            (4, "low"), (3, "low"),
            (2, "info"), (0, "info"),
        ]:
            self.assertEqual(_severity_from_score(score), want, score)


class ProviderFlagMapping(unittest.TestCase):
    """AiConnection.provider → vulnhuntr -l flag + env var."""

    def test_anthropic(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _PROVIDER_TO_LLM_FLAG,
            _env_key_for_provider,
        )

        self.assertEqual(_PROVIDER_TO_LLM_FLAG["anthropic"], "claude")
        self.assertEqual(_env_key_for_provider("anthropic"), "ANTHROPIC_API_KEY")

    def test_openai_and_compatible(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _PROVIDER_TO_LLM_FLAG,
            _env_key_for_provider,
        )

        self.assertEqual(_PROVIDER_TO_LLM_FLAG["openai"], "gpt")
        self.assertEqual(_PROVIDER_TO_LLM_FLAG["openai_compatible"], "gpt")
        self.assertEqual(_env_key_for_provider("openai"), "OPENAI_API_KEY")
        self.assertEqual(
            _env_key_for_provider("openai_compatible"), "OPENAI_API_KEY"
        )


class SupportsKinds(unittest.TestCase):
    def test_accepts_source_and_unknown(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )
        from shared.definitions.artifacts import ArtifactKind

        p = VulnhuntrRunnerProvider(
            slug="ai.vulnhuntr",
            image="rengine-vulnhuntr:latest",
            credential_ref=None,
        )
        self.assertTrue(p.supports(ArtifactKind.NPM_PACKAGE))
        self.assertTrue(p.supports(ArtifactKind.PYPI_PACKAGE))
        self.assertTrue(p.supports(ArtifactKind.UNKNOWN))

    def test_rejects_binaries(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )
        from shared.definitions.artifacts import ArtifactKind

        p = VulnhuntrRunnerProvider(
            slug="ai.vulnhuntr",
            image="rengine-vulnhuntr:latest",
            credential_ref=None,
        )
        for k in (
            ArtifactKind.ELF, ArtifactKind.PE, ArtifactKind.MACHO,
            ArtifactKind.APK, ArtifactKind.DOCKER_IMAGE,
        ):
            self.assertFalse(p.supports(k), k)


class SourceExtractSafety(unittest.TestCase):
    """_extract_source_to_dir must refuse absolute / parent-traversal
    entries AND cap the file count."""

    def test_extracts_small_tarball(self):
        import tarfile

        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _extract_source_to_dir,
        )

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "src"
            src.mkdir()
            (src / "a.py").write_text("print('a')")
            (src / "b.py").write_text("print('b')")
            tar_path = td / "pkg.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tar:
                tar.add(src, arcname="src")

            dest = td / "dest"
            dest.mkdir()
            n = _extract_source_to_dir(tar_path, dest, max_files=100)
            # Assertions must stay inside the `with` block — the
            # tempdir is torn down on exit, so paths outside it
            # would silently return False.
            self.assertGreaterEqual(n, 2)
            self.assertTrue((dest / "src" / "a.py").exists())
            self.assertTrue((dest / "src" / "b.py").exists())

    def test_rejects_over_file_cap(self):
        import tarfile

        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _extract_source_to_dir,
        )

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src = td / "src"
            src.mkdir()
            for i in range(10):
                (src / f"f{i}.py").write_text("x")
            tar_path = td / "pkg.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tar:
                tar.add(src, arcname="src")

            dest = td / "dest"
            dest.mkdir()
            with self.assertRaises(RuntimeError) as cm:
                _extract_source_to_dir(tar_path, dest, max_files=3)
            self.assertIn("max_files", str(cm.exception))

    def test_rejects_non_archive(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _extract_source_to_dir,
        )

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            weird = td / "random.bin"
            weird.write_bytes(b"\x00\x01\x02not an archive")
            dest = td / "dest"
            dest.mkdir()
            with self.assertRaises(RuntimeError):
                _extract_source_to_dir(weird, dest, max_files=100)


class CostBudgetCounters(unittest.TestCase):
    """_count_python_loc counts non-blank lines in .py files under
    the extracted source root — the honest cost proxy."""

    def test_counts_non_blank_lines(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _count_python_loc,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "a.py").write_text("x = 1\n\ny = 2\n\n# comment\n")
            (root / "b.py").write_text("print('hi')\n")
            (root / "c.txt").write_text("not python\n")
            # Non-blank: x=1, y=2, # comment, print = 4 lines
            self.assertEqual(_count_python_loc(root), 4)

    def test_handles_nested_tree(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _count_python_loc,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "pkg").mkdir()
            (root / "pkg" / "a.py").write_text("one\ntwo\n")
            (root / "pkg" / "sub").mkdir()
            (root / "pkg" / "sub" / "b.py").write_text("three\nfour\nfive\n")
            self.assertEqual(_count_python_loc(root), 5)

    def test_empty_tree_zero(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _count_python_loc,
        )

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(_count_python_loc(Path(td)), 0)


class CostBudgetClamps(unittest.TestCase):
    """The provider constructor clamps max_files, max_loc and
    timeout_s into safe ranges so an operator-supplied extreme
    value can't blow out the system."""

    def test_max_loc_clamped(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        tiny = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, max_loc=1
        )
        self.assertEqual(tiny._max_loc, 100)  # min clamp

        huge = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, max_loc=10_000_000
        )
        self.assertEqual(huge._max_loc, 1_000_000)  # max clamp

    def test_max_files_clamped(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        tiny = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, max_files=1
        )
        self.assertEqual(tiny._max_files, 10)

        huge = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, max_files=999_999
        )
        self.assertEqual(huge._max_files, 50000)

    def test_strict_default_false(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None
        )
        self.assertFalse(p._strict_entry_points)


class IncludeExcludeFilter(unittest.TestCase):
    """_apply_include_exclude_filters removes .py files that fail
    the filter so Vulnhuntr's walker never sees them (costing
    tokens on files the operator already said to skip)."""

    def _tree(self, root: Path, layout: list[str]) -> None:
        """Build a scratch tree from a list of relative file paths."""
        for rel in layout:
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x = 1\n")

    def test_default_excludes_skip_tests_venv_vendor(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _DEFAULT_EXCLUDE_GLOBS,
            _apply_include_exclude_filters,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._tree(
                root,
                [
                    "src/app.py",
                    "src/handlers/login.py",
                    "tests/test_app.py",
                    "src/tests/test_handlers.py",
                    ".venv/lib/pkg.py",
                    "vendor/third.py",
                    "migrations/0001.py",
                    "src/proto_pb2.py",
                ],
            )
            kept, removed = _apply_include_exclude_filters(
                root, include_globs=None, exclude_globs=_DEFAULT_EXCLUDE_GLOBS
            )

            survivors = sorted(
                p.relative_to(root).as_posix() for p in root.rglob("*.py")
            )
            self.assertEqual(
                survivors, ["src/app.py", "src/handlers/login.py"]
            )
            self.assertEqual(kept, 2)
            self.assertEqual(removed, 6)

    def test_empty_exclude_keeps_everything(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _apply_include_exclude_filters,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._tree(root, ["a.py", "tests/test_x.py"])
            kept, removed = _apply_include_exclude_filters(
                root, include_globs=None, exclude_globs=()
            )
            self.assertEqual(kept, 2)
            self.assertEqual(removed, 0)

    def test_include_narrows_to_subset(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _apply_include_exclude_filters,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._tree(
                root,
                [
                    "src/api/users.py",
                    "src/api/auth.py",
                    "src/db/models.py",
                    "src/utils/log.py",
                ],
            )
            kept, removed = _apply_include_exclude_filters(
                root,
                include_globs=("src/api/**",),
                exclude_globs=(),
            )

            survivors = sorted(
                p.relative_to(root).as_posix() for p in root.rglob("*.py")
            )
            self.assertEqual(
                survivors, ["src/api/auth.py", "src/api/users.py"]
            )
            self.assertEqual(kept, 2)
            self.assertEqual(removed, 2)

    def test_exclude_wins_over_include(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _apply_include_exclude_filters,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._tree(
                root,
                ["src/api/a.py", "src/api/test_a.py"],
            )
            kept, removed = _apply_include_exclude_filters(
                root,
                include_globs=("src/api/**",),
                exclude_globs=("**/test_*.py",),
            )
            self.assertEqual(kept, 1)
            self.assertEqual(removed, 1)
            self.assertTrue((root / "src/api/a.py").exists())
            self.assertFalse((root / "src/api/test_a.py").exists())

    def test_malformed_glob_ignored(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _apply_include_exclude_filters,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._tree(root, ["a.py"])
            # `[` is a malformed character class in glob; should be
            # ignored without raising.
            kept, removed = _apply_include_exclude_filters(
                root, include_globs=None, exclude_globs=("[",)
            )
            self.assertEqual(kept, 1)


class ConstructorGlobRouting(unittest.TestCase):
    """The provider constructor routes `None` vs `()` to different
    defaults — `None` means "use safe defaults", `()` means "no
    filter, scan everything"."""

    def test_default_excludes_when_none(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _DEFAULT_EXCLUDE_GLOBS,
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, exclude_globs=None
        )
        self.assertEqual(p._exclude_globs, _DEFAULT_EXCLUDE_GLOBS)

    def test_empty_tuple_means_no_filter(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, exclude_globs=()
        )
        self.assertEqual(p._exclude_globs, ())

    def test_include_none_means_no_include_filter(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, include_globs=None
        )
        self.assertIsNone(p._include_globs)


class VulnhuntrIgnoreFile(unittest.TestCase):
    """.vulnhuntrignore at the extracted source root is read like
    .gitignore — one glob per line, comments and blanks skipped —
    and merged into the effective exclude list."""

    def test_reads_patterns(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _read_vulnhuntrignore,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".vulnhuntrignore").write_text(
                "# project-authored exclusions\n"
                "src/legacy/**\n"
                "\n"
                "# flaky known-FP\n"
                "src/compat/*.py\n"
            )
            self.assertEqual(
                _read_vulnhuntrignore(root),
                ("src/legacy/**", "src/compat/*.py"),
            )

    def test_missing_file_returns_empty(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _read_vulnhuntrignore,
        )

        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(_read_vulnhuntrignore(Path(td)), ())

    def test_empty_file_returns_empty(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _read_vulnhuntrignore,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".vulnhuntrignore").write_text("\n# nothing here\n\n")
            self.assertEqual(_read_vulnhuntrignore(root), ())


class MinConfidenceClamp(unittest.TestCase):
    """min_confidence is clamped to [0, 10] on the Vulnhuntr scale,
    and invalid types fall back to the default (6)."""

    def test_default_six(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None
        )
        self.assertEqual(p._min_confidence, 6)

    def test_clamp_below(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, min_confidence=-5
        )
        self.assertEqual(p._min_confidence, 0)

    def test_clamp_above(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, min_confidence=999
        )
        self.assertEqual(p._min_confidence, 10)

    def test_invalid_falls_back(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            VulnhuntrRunnerProvider,
        )

        p = VulnhuntrRunnerProvider(
            slug="t", image="img", credential_ref=None, min_confidence="xyz"
        )
        self.assertEqual(p._min_confidence, 6)


class FingerprintStability(unittest.TestCase):
    """Same analysis text → same fingerprint. Different blobs → different."""

    def test_same_input_same_fp(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        rec = _make_record(analysis="LFI via open()", vulns=["LFI"])
        a = _parse_vulnhuntr_output(rec, capability="c", blob_sha256="s1")
        b = _parse_vulnhuntr_output(rec, capability="c", blob_sha256="s1")
        self.assertEqual(a[0]["fingerprint"], b[0]["fingerprint"])

    def test_different_blob_different_fp(self):
        from stages.artifact_analysis.providers.vulnhuntr_runner import (
            _parse_vulnhuntr_output,
        )

        rec = _make_record(analysis="LFI via open()", vulns=["LFI"])
        a = _parse_vulnhuntr_output(rec, capability="c", blob_sha256="s1")
        b = _parse_vulnhuntr_output(rec, capability="c", blob_sha256="s2")
        self.assertNotEqual(a[0]["fingerprint"], b[0]["fingerprint"])


if __name__ == "__main__":
    unittest.main()
