"""Ticket 40 foundation tests — config, adapter, service wrapper.

No real Strix binary needed. The service tests use a tiny shell-script
fake that writes a canned findings file.
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from shared.enums.instance import AIProvider
from shared.services.strix.adapter import (
    StrixFinding,
    StrixRunResult,
    strix_findings_to_vuln_rows,
)
from shared.services.strix.config import (
    MissingStrixCredentials,
    StrixConnection,
    strix_config_for,
    strix_llm_for,
)
from shared.services.strix.service import StrixInvocation, StrixService


class ConfigReuse(unittest.TestCase):
    """The one-connection rule — AiConnection → Strix config."""

    def test_anthropic_connection_emits_anthropic_litellm_prefix(self):
        c = StrixConnection(
            provider=AIProvider.ANTHROPIC.value,
            model="claude-sonnet-4-6",
            api_key="sk-ant-demo",
        )
        self.assertEqual(strix_llm_for(c), "anthropic/claude-sonnet-4-6")
        cfg = strix_config_for(c)
        self.assertEqual(cfg["env"]["STRIX_LLM"], "anthropic/claude-sonnet-4-6")
        self.assertEqual(cfg["env"]["LLM_API_KEY"], "sk-ant-demo")
        self.assertNotIn("OPENAI_API_BASE", cfg["env"])

    def test_openai_compatible_passes_base_url(self):
        c = StrixConnection(
            provider=AIProvider.OPENAI_COMPATIBLE.value,
            model="qwen-coder-32b",
            api_key="sk-local",
            base_url="http://10.0.0.5:1234/v1",
        )
        cfg = strix_config_for(c)
        self.assertEqual(cfg["env"]["STRIX_LLM"], "openai/qwen-coder-32b")
        self.assertEqual(cfg["env"]["OPENAI_API_BASE"], "http://10.0.0.5:1234/v1")

    def test_empty_api_key_rejected(self):
        c = StrixConnection(
            provider=AIProvider.OPENAI.value, model="gpt-4o", api_key=""
        )
        with self.assertRaises(MissingStrixCredentials):
            strix_config_for(c)

    def test_empty_model_rejected(self):
        c = StrixConnection(
            provider=AIProvider.OPENAI.value, model="", api_key="sk"
        )
        with self.assertRaises(MissingStrixCredentials):
            strix_config_for(c)

    def test_unsupported_provider_rejected(self):
        c = StrixConnection(provider="nonsense", model="x", api_key="k")
        with self.assertRaises(MissingStrixCredentials):
            strix_config_for(c)


class FindingsAdapter(unittest.TestCase):
    def test_strix_findings_become_vuln_rows_with_stable_fingerprints(self):
        result = StrixRunResult(
            run_id="r1",
            target="https://acme.example/login",
            findings=(
                StrixFinding(
                    title="Reflected XSS in q parameter",
                    severity="HIGH",
                    description="payload reflects unencoded",
                    url="https://acme.example/search?q=<script>",
                    cwe_ids=("CWE-79",),
                    evidence={"payload": "<script>1</script>"},
                ),
                StrixFinding(
                    title="",
                    severity="low",
                    url="https://acme.example/healthz",
                ),
            ),
        )
        rows = strix_findings_to_vuln_rows(result, scan_id="s1")
        self.assertEqual(len(rows), 2)
        xss, empty = rows
        self.assertEqual(xss["severity"], "high")  # coerced
        self.assertEqual(xss["capability_name"], "strix.web_pentest")
        self.assertEqual(xss["matched_at"], "https://acme.example/search?q=<script>")
        self.assertEqual(xss["cwe_ids"], ["CWE-79"])
        self.assertEqual(xss["template_id"], "strix.reflected-xss-in-q-parameter")
        self.assertEqual(len(xss["fingerprint"]), 16)
        self.assertEqual(xss["scan_id"], "s1")

        # Empty-title finding falls back to a hash-based template_id
        self.assertTrue(empty["template_id"].startswith("strix."))

    def test_same_strix_finding_fingerprints_the_same_twice(self):
        f = StrixFinding(
            title="SQLi in login",
            severity="critical",
            url="https://x/login?u=1",
        )
        rows_a = strix_findings_to_vuln_rows(StrixRunResult(run_id="a", target="t", findings=(f,)))
        rows_b = strix_findings_to_vuln_rows(StrixRunResult(run_id="b", target="t", findings=(f,)))
        self.assertEqual(rows_a[0]["fingerprint"], rows_b[0]["fingerprint"])


class ServiceWrapper(unittest.TestCase):
    """Run the service against a fake 'strix' binary that writes a
    pre-canned findings file. Tests the exec + parse path without a
    real Strix install."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.workdir = Path(self.tmp.name)
        # Fake Strix: writes two JSON findings to STRIX_FINDINGS_PATH, exits 0.
        self.fake = self.workdir / "fake-strix"
        self.fake.write_text(
            "#!/bin/sh\n"
            'cat > "$STRIX_FINDINGS_PATH" <<EOF\n'
            '{"title":"Open redirect","severity":"medium","url":"https://x/r?u=a"}\n'
            '{"title":"Secret in response","severity":"high","evidence":{"snippet":"sk-..."}}\n'
            "EOF\n"
            "exit 0\n"
        )
        self.fake.chmod(self.fake.stat().st_mode | stat.S_IXUSR)
        self.loop = asyncio.new_event_loop()

    def tearDown(self) -> None:
        self.loop.close()
        self.tmp.cleanup()

    def test_run_parses_fake_findings(self):
        svc = StrixService(strix_binary=str(self.fake))
        inv = StrixInvocation(
            target="https://x/",
            config={"env": {"STRIX_LLM": "openai/gpt-4o", "LLM_API_KEY": "k"}},
            run_id="test-run",
            workspace_dir=self.workdir / "run",
        )
        result = self.loop.run_until_complete(svc.run(inv))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(len(result.findings), 2)
        titles = {f.title for f in result.findings}
        self.assertEqual(titles, {"Open redirect", "Secret in response"})
        # Config written to disk
        cfg_path = (self.workdir / "run" / "strix-config.json")
        self.assertTrue(cfg_path.exists())
        self.assertEqual(json.loads(cfg_path.read_text())["env"]["LLM_API_KEY"], "k")

    def test_run_handles_missing_findings_file(self):
        """Fake that exits 0 but writes no findings file (e.g. Strix
        ran but found nothing) — service returns an empty result, not
        an error."""
        no_findings = self.workdir / "no-findings-strix"
        no_findings.write_text("#!/bin/sh\nexit 0\n")
        no_findings.chmod(no_findings.stat().st_mode | stat.S_IXUSR)
        svc = StrixService(strix_binary=str(no_findings))
        inv = StrixInvocation(
            target="https://x/",
            config={"env": {"STRIX_LLM": "x/y", "LLM_API_KEY": "k"}},
            run_id="r",
            workspace_dir=self.workdir / "run2",
        )
        result = self.loop.run_until_complete(svc.run(inv))
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.findings, ())

    def test_run_handles_malformed_line(self):
        malformed = self.workdir / "malformed-strix"
        malformed.write_text(
            "#!/bin/sh\n"
            'cat > "$STRIX_FINDINGS_PATH" <<EOF\n'
            '{"title":"OK","severity":"low"}\n'
            'not-json-at-all\n'
            'EOF\n'
            "exit 0\n"
        )
        malformed.chmod(malformed.stat().st_mode | stat.S_IXUSR)
        svc = StrixService(strix_binary=str(malformed))
        inv = StrixInvocation(
            target="https://x/",
            config={"env": {"STRIX_LLM": "x/y", "LLM_API_KEY": "k"}},
            run_id="r",
            workspace_dir=self.workdir / "run3",
        )
        result = self.loop.run_until_complete(svc.run(inv))
        # Malformed line is skipped with a warning; the good line survives
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(result.findings[0].title, "OK")


if __name__ == "__main__":
    unittest.main()
