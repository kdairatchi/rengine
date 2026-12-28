"""ContainerArtifactProvider + manifest + health-probe tests."""

from __future__ import annotations

import json
import unittest
from unittest import mock

from stages.artifact_analysis.providers.container import (
    ContainerArtifactProvider,
    ContainerManifest,
    ContainerManifestError,
    _parse_findings,
)


_VALID = {
    "capability_name": "example.yarascan",
    "image": "ghcr.io/x/yarascan:v1",
    "argv_template": ["scan", "--json", "{blob_path}"],
    "supports_kinds": ["elf", "pe"],
    "timeout_s": 30,
}


class ManifestParseTests(unittest.TestCase):
    def test_minimum_valid_manifest(self):
        m = ContainerManifest.parse(_VALID)
        self.assertEqual(m.capability_name, "example.yarascan")
        self.assertEqual(m.image, "ghcr.io/x/yarascan:v1")
        self.assertEqual(m.argv_template, ("scan", "--json", "{blob_path}"))
        self.assertEqual(m.supports_kinds, frozenset({"elf", "pe"}))
        self.assertEqual(m.network, "none")  # safe default
        self.assertEqual(m.run_as_user, "65534:65534")  # safe default
        self.assertTrue(m.read_only_root)

    def test_rejects_non_dict(self):
        for bad in ["string", 42, [], None]:
            with self.assertRaises(ContainerManifestError):
                ContainerManifest.parse(bad)  # type: ignore[arg-type]

    def test_rejects_missing_capability_name(self):
        bad = dict(_VALID)
        bad.pop("capability_name")
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_slash_in_capability(self):
        bad = dict(_VALID, capability_name="../etc/passwd")
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_empty_image(self):
        bad = dict(_VALID, image="")
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_non_list_argv(self):
        bad = dict(_VALID, argv_template="scan {blob_path}")
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_empty_argv_entry(self):
        bad = dict(_VALID, argv_template=["scan", "", "{blob_path}"])
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_non_list_supports_kinds(self):
        bad = dict(_VALID, supports_kinds="elf,pe")
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_env_key_with_equals(self):
        bad = dict(_VALID, extra_env={"FOO=BAR": "x"})
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)

    def test_rejects_env_value_non_scalar(self):
        bad = dict(_VALID, extra_env={"FOO": {"nested": "no"}})
        with self.assertRaises(ContainerManifestError):
            ContainerManifest.parse(bad)


class FindingParserTests(unittest.TestCase):
    def test_parses_valid_finding(self):
        raw = json.dumps(
            [
                {
                    "template_id": "foo.test.001",
                    "severity": "HIGH",
                    "matched_at": "elf://deadbeef/.text+0x1234",
                    "cwe_ids": ["CWE-78"],
                    "cve_ids": ["CVE-2026-0001"],
                    "description": "reach-around",
                    "evidence": {"detail": "x"},
                }
            ]
        ).encode()
        findings = _parse_findings(raw, "foo.scanner")
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.template_id, "foo.test.001")
        self.assertEqual(f.severity, "HIGH")
        self.assertEqual(f.cwe_ids, ("CWE-78",))
        self.assertEqual(f.cve_ids, ("CVE-2026-0001",))
        self.assertEqual(f.evidence["detail"], "x")
        # Provider tag auto-added
        self.assertEqual(f.evidence["source_provider"], "foo.scanner")

    def test_coerces_unknown_severity_to_INFO(self):
        raw = json.dumps(
            [
                {
                    "template_id": "foo.001",
                    "severity": "APOCALYPTIC",
                    "matched_at": "elf://x",
                }
            ]
        ).encode()
        findings = _parse_findings(raw, "foo")
        self.assertEqual(findings[0].severity, "INFO")

    def test_drops_entries_without_required_fields(self):
        raw = json.dumps(
            [
                {"template_id": "", "severity": "HIGH", "matched_at": "x"},
                {"template_id": "ok", "severity": "HIGH", "matched_at": ""},
                {"template_id": "ok", "severity": "HIGH", "matched_at": "x"},
                "not-even-an-object",
                42,
            ]
        ).encode()
        findings = _parse_findings(raw, "foo")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].template_id, "ok")

    def test_malformed_json_returns_empty(self):
        self.assertEqual(_parse_findings(b"not json", "foo"), [])

    def test_non_array_returns_empty(self):
        self.assertEqual(
            _parse_findings(b'{"not": "array"}', "foo"), []
        )

    def test_caps_findings_per_run(self):
        # 1000 valid entries → should be clamped to 500
        raw = json.dumps(
            [
                {
                    "template_id": f"t.{i}",
                    "severity": "LOW",
                    "matched_at": f"x/{i}",
                }
                for i in range(1000)
            ]
        ).encode()
        findings = _parse_findings(raw, "foo")
        self.assertEqual(len(findings), 500)


class DockerCmdAssemblyTests(unittest.TestCase):
    def test_default_safety_flags_present(self):
        m = ContainerManifest.parse(_VALID)
        p = ContainerArtifactProvider(m)
        name = ContainerArtifactProvider.make_container_name("example.yarascan")
        argv = p._build_docker_cmd("/tmp/sample.bin", name)
        self.assertEqual(argv[0], "docker")
        self.assertEqual(argv[1], "run")
        self.assertIn("--rm", argv)
        self.assertIn("--name", argv)
        self.assertIn(name, argv)
        self.assertIn("--network=none", argv)
        self.assertIn("--memory=512m", argv)
        self.assertIn("--cpus=1.0", argv)
        self.assertIn("--user=65534:65534", argv)
        self.assertIn("--read-only", argv)
        self.assertIn("-v", argv)
        v_idx = argv.index("-v")
        self.assertEqual(argv[v_idx + 1], "/tmp/sample.bin:/input:ro")
        self.assertIn("ghcr.io/x/yarascan:v1", argv)
        self.assertIn("/input", argv)

    def test_container_name_is_safe_and_unique(self):
        a = ContainerArtifactProvider.make_container_name("foo.bar.baz")
        b = ContainerArtifactProvider.make_container_name("foo.bar.baz")
        self.assertNotEqual(a, b)
        self.assertTrue(a.startswith("rengine-scan--"))
        self.assertNotIn(".", a.replace("rengine-scan--", "").split("--")[0])

    def test_extra_env_passed_through(self):
        m = ContainerManifest.parse(
            dict(_VALID, extra_env={"LOG": "debug", "MODE": "fast"})
        )
        p = ContainerArtifactProvider(m)
        argv = p._build_docker_cmd("/tmp/x", "name1")
        self.assertIn("LOG=debug", argv)
        self.assertIn("MODE=fast", argv)

    def test_network_override_respected(self):
        m = ContainerManifest.parse(dict(_VALID, network="bridge"))
        p = ContainerArtifactProvider(m)
        argv = p._build_docker_cmd("/tmp/x", "name1")
        self.assertIn("--network=bridge", argv)
        self.assertNotIn("--network=none", argv)

    def test_supports_only_declared_kinds(self):
        m = ContainerManifest.parse(_VALID)
        p = ContainerArtifactProvider(m)
        self.assertTrue(p.supports("elf"))
        self.assertTrue(p.supports("pe"))
        self.assertFalse(p.supports("apk"))


class HealthProbeContainerTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_docker_binary(self):
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import (
            probe_container_image,
        )

        with mock.patch(
            "shared.services.artifact_provider_health.shutil.which",
            return_value=None,
        ):
            status, msg = await probe_container_image("ghcr.io/x/y:v1")
        self.assertEqual(status, MarketplacePackHealth.UNHEALTHY)
        self.assertIn("docker", msg)

    async def test_empty_image_ref(self):
        from shared.models.marketplace import MarketplacePackHealth
        from shared.services.artifact_provider_health import (
            probe_container_image,
        )

        with mock.patch(
            "shared.services.artifact_provider_health.shutil.which",
            return_value="/usr/bin/docker",
        ):
            status, msg = await probe_container_image("")
        self.assertEqual(status, MarketplacePackHealth.UNHEALTHY)
        self.assertIn("valid reference", msg)


if __name__ == "__main__":
    unittest.main()
