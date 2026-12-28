"""Coverage reporter tests.

Verifies the per-scan coverage finding correctly separates two gap
lenses: fleet-blind families (never claimed by any provider) and
scan-negative families (claimed but not triggered on this binary).
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from shared.services.artifact_ingest.base import ArtifactFinding
from stages.artifact_analysis.coverage_reporter import CoverageReporter


def _fixture_catalog(root: Path) -> None:
    (root / "taxonomy.json").write_text(json.dumps({
        "families": [
            {"id": "BIN-MEM", "name": "Memory safety",
             "summary": "mem bugs",
             "leaves": [
                 {"id": "BIN-MEM-001", "cwe_candidates": [125]},
                 {"id": "BIN-MEM-002", "cwe_candidates": [787]},
             ]},
            {"id": "BIN-CRYPTO", "name": "Crypto misuse",
             "summary": "crypto bugs",
             "leaves": [
                 {"id": "BIN-CRYPTO-002", "cwe_candidates": [338]},
                 {"id": "BIN-CRYPTO-004", "cwe_candidates": [327]},
             ]},
            {"id": "BIN-INT", "name": "Integer bugs",
             "summary": "int bugs",
             "leaves": [
                 {"id": "BIN-INT-001", "cwe_candidates": [190]},
             ]},
        ]
    }))
    (root / "provider-capabilities.json").write_text(json.dumps({
        "providers": [
            {"capability_name": "p.mem", "family_ids": ["BIN-MEM"]},
            {"capability_name": "p.crypto", "family_ids": ["BIN-CRYPTO"]},
            # Note: no provider for BIN-INT — fleet-blind.
        ]
    }))


class CatalogLoadingTests(unittest.TestCase):
    def test_missing_catalog_leaves_reporter_disabled(self):
        with TemporaryDirectory() as td:
            cat = Path(td)
            reporter = CoverageReporter(catalog_root=cat)
            self.assertFalse(reporter.catalog_loaded)
            self.assertIsNone(reporter.report([], "sha256test"))

    def test_catalog_loads_from_override(self):
        with TemporaryDirectory() as td:
            cat = Path(td)
            _fixture_catalog(cat)
            reporter = CoverageReporter(catalog_root=cat)
            self.assertTrue(reporter.catalog_loaded)


class ReportShapeTests(unittest.TestCase):
    def test_empty_findings_reports_everything_as_negative_space(self):
        with TemporaryDirectory() as td:
            cat = Path(td)
            _fixture_catalog(cat)
            reporter = CoverageReporter(catalog_root=cat)
            finding = reporter.report([], "sha256test")
            self.assertIsNotNone(finding)
            self.assertEqual(finding.severity, "INFO")
            self.assertEqual(finding.template_id, "coverage.binary_families")
            # Fleet blind: BIN-INT (no provider mentions it)
            self.assertEqual(
                finding.evidence["families_with_no_provider"], ["BIN-INT"]
            )
            # Scan-negative: BIN-MEM + BIN-CRYPTO (claimed but no findings fired)
            self.assertIn("BIN-MEM", finding.evidence["families_claimed_by_fleet_not_hit_here"])
            self.assertIn("BIN-CRYPTO", finding.evidence["families_claimed_by_fleet_not_hit_here"])
            self.assertEqual(finding.evidence["families_hit_this_scan"], [])

    def test_cwe_in_finding_marks_family_as_hit(self):
        with TemporaryDirectory() as td:
            cat = Path(td)
            _fixture_catalog(cat)
            reporter = CoverageReporter(catalog_root=cat)
            findings = [
                ArtifactFinding(
                    template_id="zword.template.overflow_sinks",
                    severity="LOW",
                    matched_at="zword://sha/strcpy",
                    cwe_ids=("CWE-787",),
                    description="overflow sink",
                    evidence={},
                ),
            ]
            finding = reporter.report(findings, "sha256test")
            self.assertIsNotNone(finding)
            # BIN-MEM was hit via CWE-787
            self.assertIn("BIN-MEM", finding.evidence["families_hit_this_scan"])
            self.assertNotIn(
                "BIN-MEM", finding.evidence["families_claimed_by_fleet_not_hit_here"]
            )
            # BIN-CRYPTO still negative-space
            self.assertIn(
                "BIN-CRYPTO", finding.evidence["families_claimed_by_fleet_not_hit_here"]
            )
            # BIN-INT still fleet-blind
            self.assertIn(
                "BIN-INT", finding.evidence["families_with_no_provider"]
            )

    def test_bin_family_evidence_tag_marks_family_as_hit(self):
        with TemporaryDirectory() as td:
            cat = Path(td)
            _fixture_catalog(cat)
            reporter = CoverageReporter(catalog_root=cat)
            findings = [
                ArtifactFinding(
                    template_id="zword.template.weak_rng_imports",
                    severity="LOW",
                    matched_at="zword://sha/rand",
                    cwe_ids=(),
                    description="weak rng import",
                    evidence={"bin_family": "BIN-CRYPTO-002"},
                ),
            ]
            finding = reporter.report(findings, "sha256test")
            self.assertIsNotNone(finding)
            self.assertIn("BIN-CRYPTO", finding.evidence["families_hit_this_scan"])

    def test_full_coverage_still_reports_when_fleet_blind_exists(self):
        """Even when every CLAIMED family fires, fleet-blind families
        make the finding worth emitting."""
        with TemporaryDirectory() as td:
            cat = Path(td)
            _fixture_catalog(cat)
            reporter = CoverageReporter(catalog_root=cat)
            findings = [
                ArtifactFinding(
                    template_id="t1", severity="LOW", matched_at="x",
                    cwe_ids=("CWE-125",), description="mem", evidence={},
                ),
                ArtifactFinding(
                    template_id="t2", severity="LOW", matched_at="y",
                    cwe_ids=("CWE-338",), description="crypto", evidence={},
                ),
            ]
            finding = reporter.report(findings, "sha256test")
            self.assertIsNotNone(finding)
            self.assertEqual(
                finding.evidence["families_with_no_provider"], ["BIN-INT"]
            )
            self.assertEqual(
                finding.evidence["families_claimed_by_fleet_not_hit_here"], []
            )

    def test_only_full_coverage_and_zero_blind_returns_none(self):
        """If every family both has a provider AND got hit, no finding
        needs to be emitted."""
        with TemporaryDirectory() as td:
            cat = Path(td)
            # Catalog where every family is both claimed and hittable
            (cat / "taxonomy.json").write_text(json.dumps({
                "families": [
                    {"id": "BIN-MEM", "name": "Memory", "summary": "",
                     "leaves": [{"id": "BIN-MEM-001", "cwe_candidates": [125]}]},
                ]
            }))
            (cat / "provider-capabilities.json").write_text(json.dumps({
                "providers": [{"capability_name": "p.mem", "family_ids": ["BIN-MEM"]}]
            }))
            reporter = CoverageReporter(catalog_root=cat)
            findings = [
                ArtifactFinding(
                    template_id="t", severity="LOW", matched_at="x",
                    cwe_ids=("CWE-125",), description="mem", evidence={},
                ),
            ]
            self.assertIsNone(reporter.report(findings, "sha256test"))


if __name__ == "__main__":
    unittest.main()
