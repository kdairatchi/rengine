"""Template engine unit tests.

Covers the CHAINMAP-aware loader (evidence_grade clamp), the matcher
primitives, and the honesty gates (severity clamp by evidence grade,
Submission Sentence placeholder leak when unfilled).
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from shared.definitions.artifacts import ArtifactKind
from stages.artifact_analysis.template_engine import (
    PipelineState,
    Template,
    TemplateProvider,
    _render_submission_sentence,
    apply_matchers,
    load_templates,
)


def _write_template(root: Path, body: dict, name: str = "t.json") -> Path:
    path = root / name
    path.write_text(json.dumps(body))
    return path


_BASE = {
    "id": "t1",
    "info": {
        "name": "Test template",
        "severity_ceiling": "MEDIUM",
        "evidence_grade": "E2",
    },
    "supports_kinds": ["elf"],
    "pipeline": [{"op": "import"}],
    "matchers": [],
}


class Loader(unittest.TestCase):
    def test_minimal_template_loads(self):
        with TemporaryDirectory() as td:
            _write_template(Path(td), _BASE)
            tpls = load_templates([Path(td)])
            self.assertEqual(len(tpls), 1)
            self.assertEqual(tpls[0].id, "t1")
            # MEDIUM + E2 → clamped to LOW (E2 floor). This IS the honest
            # discipline — a template that only produces anomalies cannot
            # emit MEDIUM, it has to prove more first.
            self.assertEqual(tpls[0].info.severity_ceiling, "LOW")
            self.assertEqual(tpls[0].info.evidence_grade, "E2")

    def test_legacy_severity_alias_accepted(self):
        body = json.loads(json.dumps(_BASE))
        body["info"].pop("severity_ceiling")
        body["info"]["severity"] = "LOW"
        with TemporaryDirectory() as td:
            _write_template(Path(td), body)
            tpls = load_templates([Path(td)])
            self.assertEqual(tpls[0].info.severity_ceiling, "LOW")

    def test_severity_clamped_by_evidence_grade(self):
        """E2 template declaring CRITICAL gets clamped to LOW (E2 floor).
        Enforces the CHAINMAP state↔evidence contract at load time —
        no `severity: critical` tag can sneak out of an anomaly-level
        template."""
        body = json.loads(json.dumps(_BASE))
        body["id"] = "t2"
        body["info"]["severity_ceiling"] = "CRITICAL"
        body["info"]["evidence_grade"] = "E2"
        with TemporaryDirectory() as td:
            _write_template(Path(td), body)
            tpls = load_templates([Path(td)])
            self.assertEqual(tpls[0].info.severity_ceiling, "LOW")

    def test_e4_allows_high(self):
        body = json.loads(json.dumps(_BASE))
        body["id"] = "t3"
        body["info"]["severity_ceiling"] = "HIGH"
        body["info"]["evidence_grade"] = "E4"
        with TemporaryDirectory() as td:
            _write_template(Path(td), body)
            tpls = load_templates([Path(td)])
            self.assertEqual(tpls[0].info.severity_ceiling, "HIGH")

    def test_invalid_severity_rejects(self):
        body = json.loads(json.dumps(_BASE))
        body["info"]["severity_ceiling"] = "URGENT"
        with TemporaryDirectory() as td:
            _write_template(Path(td), body)
            self.assertEqual(load_templates([Path(td)]), ())

    def test_invalid_evidence_grade_rejects(self):
        body = json.loads(json.dumps(_BASE))
        body["info"]["evidence_grade"] = "E99"
        with TemporaryDirectory() as td:
            _write_template(Path(td), body)
            self.assertEqual(load_templates([Path(td)]), ())

    def test_duplicate_id_skipped(self):
        with TemporaryDirectory() as td:
            _write_template(Path(td), _BASE, "a.json")
            _write_template(Path(td), _BASE, "b.json")
            tpls = load_templates([Path(td)])
            self.assertEqual(len(tpls), 1)

    def test_bundled_seed_templates_load(self):
        """The 3 JSON files we ship should load without warnings on a
        clean checkout."""
        bundled = (
            Path(__file__).resolve().parents[2]
            / "stages"
            / "artifact_analysis"
            / "templates"
        )
        tpls = load_templates([bundled])
        ids = {t.id for t in tpls}
        self.assertIn("zword.template.overflow_sinks", ids)
        self.assertIn("zword.template.cmd_exec_imports", ids)
        self.assertIn("zword.template.consttime_memcmp_constant", ids)


class SubmissionSentence(unittest.TestCase):
    def test_placeholders_filled(self):
        t = Template(
            id="x",
            info=_info_with(
                submission_sentence_template=(
                    "As an attacker I could reach {symbol} at {slot_address}"
                )
            ),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(),
        )
        s = _render_submission_sentence(
            t, {"symbol": "strcpy", "slot_address": "0x11000"}
        )
        self.assertEqual(
            s, "As an attacker I could reach strcpy at 0x11000"
        )

    def test_missing_placeholder_leaks_bracketed(self):
        """Honesty test: unfilled slots stay as `[name]` so operators see
        what hedging language the Submission Sentence still has — per
        AGENTS.md ("If any word hedges, do not submit")."""
        t = Template(
            id="x",
            info=_info_with(
                submission_sentence_template=(
                    "As an attacker I could reach {symbol} resulting in {impact}"
                )
            ),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(),
        )
        s = _render_submission_sentence(t, {"symbol": "strcpy"})
        self.assertEqual(
            s, "As an attacker I could reach strcpy resulting in [impact]"
        )
        self.assertIn("[impact]", s)

    def test_no_template_returns_none(self):
        t = Template(
            id="x",
            info=_info_with(submission_sentence_template=None),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(),
        )
        self.assertIsNone(_render_submission_sentence(t, {}))


class Matchers(unittest.TestCase):
    def test_symbol_name_in_emits_per_match_with_taxonomy(self):
        tpl = Template(
            id="danger.exec",
            info=_info_with(
                evidence_grade="E4",  # allow MEDIUM ceiling in this test
                bin_family="BIN-EXEC-001",
                chainmap_family="BINARY.CMD_INJECT",
                cwe_ids=("CWE-78",),
                chain_ids=("CHAIN-001",),
                submission_sentence_template=(
                    "As an attacker I could RCE via {symbol} at {slot_address}"
                ),
            ),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(
                {
                    "type": "symbol_name_in",
                    "names": ["system", "execve"],
                    "emit_per_match": True,
                    "reason": "RCE primitive",
                },
            ),
        )
        state = PipelineState()
        state.symbols = [
            {
                "name": "system",
                "slots": [
                    {"address": 0x11000, "relocation_section": ".rela.plt"}
                ],
            },
            {"name": "printf", "slots": [{"address": 0x12000}]},
            {
                "name": "execve",
                "slots": [
                    {"address": 0x13000, "relocation_section": ".rela.plt"}
                ],
            },
        ]
        fs = apply_matchers(tpl, state, "a" * 64)
        ids = {f.template_id for f in fs}
        self.assertIn("danger.exec.system", ids)
        self.assertIn("danger.exec.execve", ids)
        self.assertNotIn("danger.exec.printf", ids)
        # Taxonomy fields propagated into evidence
        for f in fs:
            self.assertEqual(f.evidence["bin_family"], "BIN-EXEC-001")
            self.assertEqual(
                f.evidence["chainmap_family"], "BINARY.CMD_INJECT"
            )
            self.assertEqual(f.evidence["chain_ids"], ["CHAIN-001"])
            # CHAINMAP evidence contract
            self.assertEqual(f.evidence["evidence_grade"], "E4")
            self.assertEqual(f.evidence["state_at_emission"], "OBSERVATION")
            # Submission Sentence filled with the per-match symbol
            ss = f.evidence["submission_sentence"] or ""
            sym_in_finding = f.evidence["symbol"]
            self.assertIn(sym_in_finding, ss)

    def test_string_regex_captures_text(self):
        tpl = Template(
            id="t",
            info=_info_with(),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(
                {
                    "type": "string_regex",
                    "regex": r"^https://evil\.[a-z]+/",
                },
            ),
        )
        state = PipelineState()
        state.strings = [
            {"text": "https://evil.example/x", "address": 0x1000, "section": ".rodata"},
            {"text": "normal string", "address": 0x2000},
        ]
        fs = apply_matchers(tpl, state, "a" * 64)
        self.assertEqual(len(fs), 1)
        self.assertEqual(
            fs[0].evidence["text_preview"], "https://evil.example/x"
        )

    def test_caller_constant_filters_non_constant_sites(self):
        tpl = Template(
            id="t",
            info=_info_with(),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(
                {
                    "type": "caller_constant_arg",
                    "function": "strncmp",
                },
            ),
        )
        state = PipelineState()
        state.caller_args = {
            "strncmp": [
                # pure-constant site — SHOULD match
                {
                    "caller": {"address": "0xDEAD"},
                    "sources": [{"kind": "constant", "value": "0x1"}],
                },
                # parameter + constant — rejected (operator input leakage)
                {
                    "caller": {"address": "0xBEEF"},
                    "sources": [
                        {"kind": "constant"},
                        {"kind": "parameter"},
                    ],
                },
            ]
        }
        fs = apply_matchers(tpl, state, "a" * 64)
        self.assertEqual(len(fs), 1)
        self.assertIn("0xDEAD", fs[0].matched_at)

    def test_matcher_severity_override_downward_only(self):
        """Matcher can clamp lower but NEVER above the ceiling the
        template declared (itself already floor-clamped by grade)."""
        tpl = Template(
            id="t",
            info=_info_with(severity_ceiling="MEDIUM"),
            supports_kinds=frozenset({ArtifactKind.ELF}),
            pipeline=(),
            matchers=(
                {
                    "type": "symbol_name_in",
                    "names": ["x"],
                    # try to raise to CRITICAL — should be ignored
                    "severity_override": "CRITICAL",
                },
            ),
        )
        state = PipelineState()
        state.symbols = [{"name": "x", "slots": []}]
        fs = apply_matchers(tpl, state, "a" * 64)
        self.assertEqual(fs[0].severity, "MEDIUM")


def _info_with(**kw):
    from stages.artifact_analysis.template_engine import TemplateInfo

    defaults = dict(
        name="t",
        severity_ceiling="MEDIUM",
        evidence_grade="E2",
        bin_family=None,
        chainmap_family=None,
        cwe_ids=(),
        chain_ids=(),
        submission_sentence_template=None,
        positive_control=None,
        negative_control=None,
        description=None,
    )
    defaults.update(kw)
    return TemplateInfo(**defaults)


class ProviderAdapter(unittest.TestCase):
    def test_capability_name_is_template_id(self):
        t = Template(
            id="zword.template.x",
            info=_info_with(),
            supports_kinds=frozenset({ArtifactKind.ELF, ArtifactKind.PE}),
            pipeline=(),
            matchers=(),
        )
        p = TemplateProvider(t)
        self.assertEqual(p.capability_name, "zword.template.x")
        self.assertTrue(p.supports(ArtifactKind.ELF))
        self.assertTrue(p.supports(ArtifactKind.PE))
        self.assertFalse(p.supports(ArtifactKind.APK))


if __name__ == "__main__":
    unittest.main()
