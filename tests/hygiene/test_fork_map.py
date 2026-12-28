"""The fork map's paths and symbols must stay in lock-step with HEAD.

`.fork-map.json` is read by the parent workspace's fork-sidecar-guard
hook to steer new files toward existing stock surfaces. If one of its
entries goes stale (a file moves, a class renames), the hook starts
pointing authors at dead paths. These tests catch that drift at
commit time.

See FORK_MAP.md for the operator-facing glossary.
"""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

FORK_ROOT = Path(__file__).resolve().parents[2]
MAP_PATH = FORK_ROOT / ".fork-map.json"


def _load_map() -> dict:
    return json.loads(MAP_PATH.read_text())


def _path_part(reference: str) -> Path:
    # strip `::Symbol`, ` (trailing comment)`, trailing slash
    part = reference.split("::", 1)[0].split("(")[0].strip().rstrip("/")
    return FORK_ROOT / part


class ForkMapPaths(unittest.TestCase):
    """Every file / directory the map names must exist at HEAD."""

    def test_map_file_itself_is_present_and_parseable(self) -> None:
        self.assertTrue(MAP_PATH.is_file())
        data = _load_map()
        self.assertEqual(data.get("name"), "rengine-fork")
        self.assertIn("stock_patterns", data)
        self.assertIn("guarded_paths", data)

    def test_every_guarded_path_exists(self) -> None:
        for prefix in _load_map()["guarded_paths"]:
            target = FORK_ROOT / prefix
            self.assertTrue(
                target.is_dir(),
                f"guarded_paths entry {prefix!r} is not a directory under the fork",
            )

    def test_every_pattern_reference_resolves(self) -> None:
        bad: list[str] = []
        for name, spec in _load_map()["stock_patterns"].items():
            if not isinstance(spec, dict):
                continue
            for field in ("base_class", "registry", "labels", "service", "route",
                          "reference"):
                value = spec.get(field)
                if not value:
                    continue
                target = _path_part(value)
                if not target.exists():
                    bad.append(f"{name}.{field} -> {target.relative_to(FORK_ROOT)}")
        self.assertEqual(
            bad, [], "fork-map paths missing from HEAD:\n  " + "\n  ".join(bad)
        )


class ForkMapSymbols(unittest.TestCase):
    """Every `path::Symbol` reference must name a symbol defined in that file."""

    SYMBOL_PATTERNS: tuple[str, ...] = (
        r"^class {sym}\b",
        r"^{sym}\s*:\s*",
        r"^{sym}\s*=\s*",
        r"^def {sym}\s*\(",
    )

    def test_every_named_symbol_is_defined(self) -> None:
        bad: list[str] = []
        for name, spec in _load_map()["stock_patterns"].items():
            if not isinstance(spec, dict):
                continue
            for field in ("base_class", "registry", "labels", "service"):
                value = spec.get(field)
                if not value or "::" not in value:
                    continue
                path_part, _, symbol = value.partition("::")
                symbol = symbol.strip()
                target = _path_part(path_part)
                if not target.is_file():
                    continue
                text = target.read_text()
                hit = any(
                    re.search(pattern.format(sym=re.escape(symbol)), text, re.MULTILINE)
                    for pattern in self.SYMBOL_PATTERNS
                )
                if not hit:
                    bad.append(
                        f"{name}.{field} -> {target.relative_to(FORK_ROOT)}::{symbol}"
                    )
        self.assertEqual(
            bad,
            [],
            "fork-map symbols missing from their files:\n  " + "\n  ".join(bad),
        )


if __name__ == "__main__":
    unittest.main()
