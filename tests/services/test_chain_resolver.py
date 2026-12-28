"""Chain resolver tests.

Exercises the CWE→family lookup, full-coverage detection, the
honesty rule (no severity bump on constituent findings), and the
graceful-degrade path when the catalog isn't checked out.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from shared.services.artifact_ingest.base import ArtifactFinding
from stages.artifact_analysis.chain_resolver import (
    ChainResolver,
    _parse_cwe,
)


class ParseCwe(unittest.TestCase):
    def test_variants(self):
        self.assertEqual(_parse_cwe("CWE-78"), 78)
        self.assertEqual(_parse_cwe("cwe-78"), 78)
        self.assertEqual(_parse_cwe("78"), 78)
        self.assertEqual(_parse_cwe("CWE-787"), 787)

    def test_junk_returns_none(self):
        self.assertIsNone(_parse_cwe(""))
        self.assertIsNone(_parse_cwe("not a cwe"))


def _minimal_catalog() -> dict[str, dict]:
    """A reduced catalog that exercises two chains: an int→mem chain
    (CHAIN-002) and an untrusted-file→exec chain (CHAIN-001)."""
    return {
        "taxonomy": {
            "schema_version": "1.0",
            "families": [
                {
                    "id": "BIN-MEM",
                    "leaves": [
                        {"id": "BIN-MEM-001", "cwe_candidates": [125]},
                        {"id": "BIN-MEM-002", "cwe_candidates": [787]},
                    ],
                },
                {
                    "id": "BIN-INT",
                    "leaves": [
                        {"id": "BIN-INT-001", "cwe_candidates": [190, 191]},
                    ],
                },
                {
                    "id": "BIN-PARSE",
                    "leaves": [
                        {"id": "BIN-PARSE-001", "cwe_candidates": [20]},
                    ],
                },
                {
                    "id": "BIN-EXEC",
                    "leaves": [
                        {"id": "BIN-EXEC-001", "cwe_candidates": [78]},
                    ],
                },
                {
                    "id": "BIN-ISOLATION",
                    "leaves": [
                        {"id": "BIN-ISOLATION-001", "cwe_candidates": [269]},
                    ],
                },
            ],
        },
        "chains": {
            "schema_version": "1.0",
            "chains": [
                {
                    "id": "CHAIN-002",
                    "name": "int to mem",
                    "families": ["BIN-INT", "BIN-MEM"],
                    "impact_questions": ["Is the value attacker-controlled?"],
                    "stages": ["s1", "s2"],
                },
                {
                    "id": "CHAIN-001",
                    "name": "file to exec",
                    "families": [
                        "BIN-PARSE",
                        "BIN-MEM",
                        "BIN-EXEC",
                        "BIN-ISOLATION",
                    ],
                    "impact_questions": ["Who supplies the input?"],
                    "stages": ["s1", "s2"],
                },
            ],
        },
    }


class ResolverLoad(unittest.TestCase):
    def test_graceful_degrade_when_no_catalog(self):
        with TemporaryDirectory() as td:
            r = ChainResolver(Path(td))  # empty dir — no JSON files
            self.assertFalse(r.catalog_loaded)
            self.assertEqual(r.resolve([_mem_finding()]), [])

    def test_loads_minimal_catalog(self):
        with TemporaryDirectory() as td:
            data = _minimal_catalog()
            (Path(td) / "taxonomy.json").write_text(json.dumps(data["taxonomy"]))
            (Path(td) / "chains.json").write_text(json.dumps(data["chains"]))
            r = ChainResolver(Path(td))
            self.assertTrue(r.catalog_loaded)


def _mem_finding() -> ArtifactFinding:
    return ArtifactFinding(
        template_id="fork.elf.mitigation_audit.oob_write",
        severity="MEDIUM",
        matched_at="elf://x/oob",
        cwe_ids=("CWE-787",),
        description="OOB write",
        evidence={},
    )


def _int_finding() -> ArtifactFinding:
    return ArtifactFinding(
        template_id="fork.int.overflow",
        severity="MEDIUM",
        matched_at="int://x/overflow",
        cwe_ids=("CWE-190",),
        description="integer overflow",
        evidence={},
    )


def _exec_finding() -> ArtifactFinding:
    return ArtifactFinding(
        template_id="zword.dangerous_imports.cmd_exec_system",
        severity="MEDIUM",
        matched_at="zword://x/system",
        cwe_ids=("CWE-78",),
        description="system()",
        evidence={"bin_family": "BIN-EXEC-001"},
    )


def _parse_finding() -> ArtifactFinding:
    return ArtifactFinding(
        template_id="parse.untrusted",
        severity="LOW",
        matched_at="parse://x",
        cwe_ids=("CWE-20",),
        description="untrusted input",
        evidence={},
    )


def _isolation_finding() -> ArtifactFinding:
    return ArtifactFinding(
        template_id="iso.weak",
        severity="MEDIUM",
        matched_at="iso://x",
        cwe_ids=("CWE-269",),
        description="weak isolation",
        evidence={},
    )


class Resolve(unittest.TestCase):
    def setUp(self):
        self._td = TemporaryDirectory()
        data = _minimal_catalog()
        (Path(self._td.name) / "taxonomy.json").write_text(
            json.dumps(data["taxonomy"])
        )
        (Path(self._td.name) / "chains.json").write_text(
            json.dumps(data["chains"])
        )
        self.r = ChainResolver(Path(self._td.name))

    def tearDown(self):
        self._td.cleanup()

    def test_full_coverage_emits_lead(self):
        """int + mem findings → CHAIN-002 lead."""
        leads = self.r.resolve([_int_finding(), _mem_finding()])
        ids = [l.chain_id for l in leads]
        self.assertIn("CHAIN-002", ids)

    def test_partial_coverage_no_lead(self):
        """Only mem (no int) → NO CHAIN-002 lead."""
        leads = self.r.resolve([_mem_finding()])
        self.assertEqual([l.chain_id for l in leads], [])

    def test_two_chains_both_covered(self):
        leads = self.r.resolve(
            [
                _parse_finding(),
                _mem_finding(),
                _exec_finding(),
                _isolation_finding(),
                _int_finding(),
            ]
        )
        ids = {l.chain_id for l in leads}
        self.assertIn("CHAIN-001", ids)
        self.assertIn("CHAIN-002", ids)

    def test_lead_is_info_severity_never_bump(self):
        """Honesty gate: chain lead severity is ALWAYS INFO at emit."""
        leads = self.r.resolve([_int_finding(), _mem_finding()])
        for l in leads:
            self.assertEqual(l.severity, "INFO")

    def test_lead_carries_impact_questions(self):
        leads = self.r.resolve([_int_finding(), _mem_finding()])
        self.assertTrue(leads[0].impact_questions)
        self.assertIn(
            "Is the value attacker-controlled?",
            leads[0].impact_questions,
        )

    def test_lead_lists_constituent_findings(self):
        leads = self.r.resolve([_int_finding(), _mem_finding()])
        found = {t for l in leads for t in l.constituent_findings}
        self.assertIn("fork.int.overflow", found)
        self.assertIn("fork.elf.mitigation_audit.oob_write", found)

    def test_bin_family_evidence_tag_counts(self):
        """A finding whose evidence tags bin_family directly (no CWE
        needed) still reaches the resolver."""
        exec_f = _exec_finding()
        # strip CWE; rely only on evidence.bin_family
        exec_no_cwe = ArtifactFinding(
            template_id=exec_f.template_id,
            severity=exec_f.severity,
            matched_at=exec_f.matched_at,
            cwe_ids=(),
            description=exec_f.description,
            evidence={"bin_family": "BIN-EXEC-001"},
        )
        fams = self.r.families_from_findings([exec_no_cwe])
        self.assertIn("BIN-EXEC", fams)

    def test_to_artifact_finding_shape(self):
        leads = self.r.resolve([_int_finding(), _mem_finding()])
        sha = "a" * 64
        af = self.r.to_artifact_finding(sha, leads[0])
        self.assertTrue(af.template_id.startswith("chain."))
        self.assertEqual(af.severity, "INFO")
        self.assertIn("chain://", af.matched_at)
        self.assertIn("impact_questions", af.evidence)
        self.assertIn("validation_gate", af.evidence)


if __name__ == "__main__":
    unittest.main()
