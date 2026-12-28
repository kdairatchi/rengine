"""Lane 11 — three new MCP list_* tools for the kda surfaces.

The full `from mcp.tools import discover` load pulls in heavy deps
(validators, SQLModel, Celery, …) that aren't in the host unittest
bootstrap. The CI pytest suite exercises the full stack separately.
Here we verify the STRUCTURAL contract via AST alone, which is enough
to catch the three failure modes that actually hit us:

  (1) a name/description/group/Input attribute is missing
  (2) a tool landed outside mcp/tools/ (auto-discovery wouldn't find it)
  (3) a field reference drifts from the model (caught via grep below)
"""

from __future__ import annotations

import ast
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
TOOLS = ROOT / "mcp" / "tools"

KDA_TOOLS = (
    ("list_binaries.py", "list_binaries", "binaries"),
    ("list_android_runs.py", "list_android_runs", "android_runs"),
    ("list_evidence_bundles.py", "list_evidence_bundles", "evidence_bundles"),
)


def _tool_class(path: pathlib.Path) -> ast.ClassDef:
    tree = ast.parse(path.read_text())
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and any(
            isinstance(b, ast.Name) and b.id == "Tool" for b in node.bases
        ):
            return node
    raise AssertionError(f"{path}: no class subclassing Tool found")


def _assigns(cls: ast.ClassDef) -> dict[str, ast.expr]:
    out: dict[str, ast.expr] = {}
    for node in cls.body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            out[node.targets[0].id] = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.value is not None:
                out[node.target.id] = node.value
    return out


class Structure(unittest.TestCase):
    def test_file_placement(self):
        for fname, _, _ in KDA_TOOLS:
            with self.subTest(fname=fname):
                self.assertTrue(
                    (TOOLS / fname).is_file(),
                    f"Tool must live in mcp/tools/ for auto-discovery: {fname}",
                )

    def test_required_attributes_present(self):
        for fname, expected_name, expected_cmd in KDA_TOOLS:
            with self.subTest(fname=fname):
                cls = _tool_class(TOOLS / fname)
                a = _assigns(cls)
                for attr in ("name", "title", "description", "Input"):
                    self.assertIn(attr, a, f"{fname}: missing `{attr}`")
                self.assertEqual(ast.literal_eval(a["name"]), expected_name)
                if "command" in a:
                    self.assertEqual(ast.literal_eval(a["command"]), expected_cmd)

    def test_group_is_orient(self):
        for fname, _, _ in KDA_TOOLS:
            with self.subTest(fname=fname):
                cls = _tool_class(TOOLS / fname)
                a = _assigns(cls)
                self.assertIn("group", a)
                # group = ToolGroup.ORIENT.value
                node = a["group"]
                self.assertIsInstance(node, ast.Attribute)
                self.assertEqual(node.attr, "value")
                self.assertEqual(node.value.attr, "ORIENT")

    def test_has_run_method(self):
        for fname, _, _ in KDA_TOOLS:
            with self.subTest(fname=fname):
                cls = _tool_class(TOOLS / fname)
                runs = [
                    n
                    for n in cls.body
                    if isinstance(n, ast.AsyncFunctionDef) and n.name == "run"
                ]
                self.assertEqual(len(runs), 1, f"{fname}: expected one async run()")


class FieldReferences(unittest.TestCase):
    """Guard the model-drift failure mode: if a tool references a field
    that doesn't exist on the corresponding SQLModel, the dict comprehension
    in run() would crash at first invocation.

    We grep the tool source for attribute reads of the model and verify
    each one exists in the model's SQLField declarations."""

    def _field_names(self, model_path: pathlib.Path) -> set[str]:
        """Field names declared on the SQLModel subclass in model_path."""
        tree = ast.parse(model_path.read_text())
        cls = next(
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef)
            and any(
                isinstance(b, ast.Name) and b.id == "SQLModel"
                or isinstance(b, ast.Call)
                for b in n.bases
            )
        )
        return {
            node.target.id
            for node in cls.body
            if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name)
        }

    def _referenced_fields(
        self, tool_path: pathlib.Path, model_class_name: str
    ) -> set[str]:
        tree = ast.parse(tool_path.read_text())
        found: set[str] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == model_class_name
            ):
                found.add(node.attr)
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "b"  # the loop var in the dict comprehension
            ):
                found.add(node.attr)
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "r"
            ):
                found.add(node.attr)
        return found

    def test_evidence_bundles_fields_match_model(self):
        fields = self._field_names(
            ROOT / "shared" / "models" / "evidence_bundle.py"
        )
        refs = self._referenced_fields(
            TOOLS / "list_evidence_bundles.py", "EvidenceBundle"
        )
        unknown = refs - fields - {"id"}  # id comes from the base
        # Allow common Python attrs that aren't columns
        unknown -= {"ilike", "desc", "isoformat", "subquery", "in_"}
        self.assertEqual(
            set(),
            unknown,
            f"list_evidence_bundles.py references non-existent "
            f"EvidenceBundle fields: {unknown}",
        )

    def test_android_runs_fields_match_model(self):
        fields = self._field_names(
            ROOT / "shared" / "models" / "android_run.py"
        )
        refs = self._referenced_fields(
            TOOLS / "list_android_runs.py", "AndroidRun"
        )
        unknown = refs - fields - {"id"}
        unknown -= {"ilike", "desc", "isoformat", "subquery", "in_", "get"}
        self.assertEqual(
            set(),
            unknown,
            f"list_android_runs.py references non-existent "
            f"AndroidRun fields: {unknown}",
        )


if __name__ == "__main__":
    unittest.main()
