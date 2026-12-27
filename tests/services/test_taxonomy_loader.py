"""Unit tests for `shared.services.taxonomy.loader`.

Runs against the real 28 YAMLs shipped under
`shared/definitions/taxonomy/`. No reNgine stack required.
"""

from __future__ import annotations

import importlib.util
import logging
import re
import sys
import types
import unittest
from pathlib import Path


_HERE = Path(__file__).resolve().parents[2]


def _load_loader():
    # Stub shared.logging so we don't drag in the whole reNgine env.
    logging_stub = types.ModuleType("shared.logging")
    logging_stub.get_logger = lambda n: logging.getLogger(n)
    sys.modules.setdefault("shared", types.ModuleType("shared"))
    sys.modules["shared.logging"] = logging_stub

    name = "taxonomy_loader_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(
        name, _HERE / "shared/services/taxonomy/loader.py"
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_REQ_ID = re.compile(r"^[A-Z]+-[A-Z]-\d{2}$")


class TaxonomyLoader(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_loader()
        cls.registry = cls.mod.load_registry(_HERE / "shared/definitions/taxonomy")

    def test_families_count_is_28(self) -> None:
        self.assertEqual(len(self.registry.families), 28)

    def test_requirement_count_is_meaningful(self) -> None:
        # ars0n ships ~128/family × 28 families; expect well over 2500
        self.assertGreater(self.registry.requirement_count, 2500)

    def test_pillar_count_is_meaningful(self) -> None:
        # Each family has 16 pillars, some share names — expect > 400
        self.assertGreater(self.registry.pillar_count, 400)

    def test_every_requirement_id_matches_canonical_format(self) -> None:
        bad = []
        for fam in self.registry.families:
            for rid in fam.requirement_ids:
                if not _REQ_ID.match(rid):
                    bad.append(rid)
        self.assertEqual(bad, [], f"Non-canonical ids: {bad[:5]}")

    def test_known_requirement_ids_resolve(self) -> None:
        for rid in ("AUTH-A-07", "BINARY-A-01", "MOBILE-H-03", "AUTHZ-B-01"):
            with self.subTest(rid=rid):
                req = self.registry.requirement(rid)
                self.assertIsNotNone(req, f"{rid} not in registry")
                self.assertEqual(req.id, rid)
                self.assertTrue(req.name, f"{rid} has empty name")

    def test_family_membership_matches_requirement_family_code(self) -> None:
        for fam in self.registry.families:
            for rid in fam.requirement_ids:
                req = self.registry.requirement(rid)
                self.assertEqual(req.family_code, fam.code)

    def test_cwe_reverse_index_works(self) -> None:
        reqs = self.registry.by_cwe("CWE-287")  # Missing authentication
        self.assertGreater(len(reqs), 10, "CWE-287 should match many requirements")
        # Every hit really references CWE-287
        for r in reqs:
            self.assertIn("CWE-287", r.cwe)

    def test_unknown_requirement_id_returns_none(self) -> None:
        self.assertIsNone(self.registry.requirement("DOES-NOT-EXIST"))
        self.assertIsNone(self.registry.requirement("AUTH-Z-99"))

    def test_unknown_family_returns_none(self) -> None:
        self.assertIsNone(self.registry.family("NOTAFAMILY"))

    def test_unknown_cwe_returns_empty(self) -> None:
        self.assertEqual(self.registry.by_cwe("CWE-9999999"), ())

    def test_pillar_lookup_returns_requirement_ids(self) -> None:
        # AUTH-A should exist (first pillar of AUTH family)
        pil = self.registry.pillar("AUTH-A")
        self.assertIsNotNone(pil)
        self.assertEqual(pil.family_code, "AUTH")
        self.assertGreater(len(pil.requirement_ids), 0)

    def test_registry_singleton_is_cached(self) -> None:
        # Calling `registry()` twice returns the exact same instance.
        reg1 = self.mod.registry()
        reg2 = self.mod.registry()
        self.assertIs(reg1, reg2)


if __name__ == "__main__":
    unittest.main()
