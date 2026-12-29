"""Phase 1 Strix integration — foundation tests.

Covers Decision A/B structural plumbing, no live Strix container.
The runner, scope guard, and frontend land in later phases.

CI REQUIREMENT (operator gate — do NOT let the HAS_SQLMODEL skip
pattern carry these into Phase 3's CI without deps installed):

The following tests MUST run as REQUIRED in CI with sqlmodel + httpx
installed so migrations + manifest can't quietly drift:

  - AlembicSingleHead.test_single_head_after_phase_1      (no deps)
  - MarketplaceProviderTypeEnum.test_enum_members         (sqlmodel)
  - MarketplaceProviderTypeEnum.test_marketplace_pack_has_provider_type_default
  - StrixRunPhase1Columns.test_new_columns_present_with_defaults (sqlmodel)
  - StrixManifestShape.test_manifest_shape                (no deps)
  - StrixManifestShape.test_manifest_documents_v1_8_gaps  (no deps)
  - AiLedgerGuardrails.*                                  (sqlmodel)

Skipping these in CI = shipping migrations nobody has executed.
Phase 7-04 (CI pipeline) wires `pip install sqlmodel httpx validators`
into the test job and asserts 0 skipped for the names above.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "api"), str(ROOT / "worker")]


try:  # env gate — matches fork pattern: missing sqlmodel = skip, not fail
    import sqlmodel  # noqa: F401
    HAS_SQLMODEL = True
except ImportError:
    HAS_SQLMODEL = False

try:
    import httpx  # noqa: F401
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False


@unittest.skipUnless(HAS_SQLMODEL, "sqlmodel not installed")
class MarketplaceProviderTypeEnum(unittest.TestCase):
    """Decision: provider_type enum carries BLOB + RUN; existing packs
    default to BLOB via the column default + migration backfill."""

    def test_enum_members(self):
        from shared.models.marketplace import (
            MARKETPLACE_PROVIDER_TYPES,
            MarketplaceProviderType,
        )

        self.assertEqual(MarketplaceProviderType.BLOB.value, "blob")
        self.assertEqual(MarketplaceProviderType.RUN.value, "run")
        self.assertEqual(
            tuple(sorted(MARKETPLACE_PROVIDER_TYPES)),
            ("blob", "run"),
        )

    def test_marketplace_pack_has_provider_type_default(self):
        from shared.models.marketplace import MarketplacePack

        # Not touching the DB — checking the column's SQLModel default
        # is what the migration backfills to.
        col = MarketplacePack.model_fields["provider_type"]
        self.assertEqual(col.default, "blob")

    def test_marketplace_pack_schema_version_default(self):
        from shared.models.marketplace import MarketplacePack

        col = MarketplacePack.model_fields["schema_version"]
        self.assertEqual(col.default, 1)


@unittest.skipUnless(HAS_SQLMODEL, "sqlmodel not installed")
class StrixRunPhase1Columns(unittest.TestCase):
    """Decision A: StrixRun extends in place with 9 new columns."""

    def test_new_columns_present_with_defaults(self):
        from shared.models.strix_run import StrixRun

        fields = StrixRun.model_fields
        for name, want_default in [
            ("campaign_id", None),
            ("provider", "strix"),
            ("scope_snapshot", {}),
            ("config_hash", None),
            ("spent_usd", 0.0),
            ("tokens_in", 0),
            ("tokens_out", 0),
            ("audit_log_path", None),
            ("findings_count", 0),
        ]:
            self.assertIn(name, fields, name)
            got = fields[name].default
            # `scope_snapshot` uses json_dict() helper which returns a
            # default_factory; compare by instantiating.
            if callable(getattr(fields[name], "default_factory", None)):
                got = fields[name].default_factory()
            self.assertEqual(got, want_default, name)

    def test_original_columns_untouched(self):
        from shared.models.strix_run import StrixRun

        fields = StrixRun.model_fields
        for name in (
            "id", "target", "state", "ai_connection_id", "project_id",
            "binary_id", "max_budget_usd", "max_turns", "instruction",
            "result_json", "stderr_tail", "exit_code",
        ):
            self.assertIn(name, fields, name)


class ProviderFindingShape(unittest.TestCase):
    """Decision B: ProviderFinding sits beside BinaryFinding with the
    master-prompt §1.4 schema. Pure dataclass — no DB layer here."""

    def test_full_record_builds(self):
        from shared.definitions.provider_finding import (
            Evidence,
            ProviderFinding,
            Reachability,
        )

        f = ProviderFinding(
            provider="strix",
            provider_version="1.8.0",
            run_id="abc-123",
            target="https://api.example.com/v1/users/42",
            vuln_class="idor",
            severity="high",
            title="IDOR on /v1/users/{id}",
            evidence=Evidence(
                poc="curl -H 'Auth: ...' https://api.example.com/v1/users/42",
                reachability=Reachability(
                    source="request.user_id",
                    sink="UserModel.get",
                    path=("router", "controller", "model"),
                    hop_count=3,
                    sanitizer_seen=False,
                ),
                falsification_verdict="confirmed",
                raw_output="(agent transcript)",
            ),
            confidence=0.92,
            cost_usd=0.34,
            runtime_ms=125000,
            metadata={"agent": "exploit", "tool_calls": 14},
        )
        self.assertEqual(f.vuln_class, "idor")
        self.assertEqual(f.severity, "high")
        self.assertEqual(f.evidence.falsification_verdict, "confirmed")
        self.assertEqual(f.evidence.reachability.hop_count, 3)

    def test_fingerprint_stable_across_retries(self):
        from shared.definitions.provider_finding import (
            Evidence,
            ProviderFinding,
        )

        def _f(poc: str, confidence: float):
            return ProviderFinding(
                provider="strix",
                provider_version="1.8.0",
                run_id="x",
                target="https://api.example.com/users/1",
                vuln_class="idor",
                severity="high",
                title="IDOR on /users/{id}",
                evidence=Evidence(poc=poc, raw_output=""),
                confidence=confidence,
            )

        # Different PoC text + confidence → same fingerprint (same
        # provider, class, target, title). Retries don't dupe triage.
        a = _f("curl A", 0.7).fingerprint()
        b = _f("curl B (longer evidence)", 0.9).fingerprint()
        self.assertEqual(a, b)
        self.assertEqual(len(a), 16)

    def test_fingerprint_changes_on_different_target(self):
        from shared.definitions.provider_finding import (
            Evidence,
            ProviderFinding,
        )

        a = ProviderFinding(
            provider="strix",
            provider_version="1.8.0",
            run_id="x",
            target="https://api.example.com/users/1",
            vuln_class="idor",
            severity="high",
            title="IDOR",
            evidence=Evidence(),
        ).fingerprint()
        b = ProviderFinding(
            provider="strix",
            provider_version="1.8.0",
            run_id="x",
            target="https://api.example.com/orders/1",
            vuln_class="idor",
            severity="high",
            title="IDOR",
            evidence=Evidence(),
        ).fingerprint()
        self.assertNotEqual(a, b)


class CampaignAnalysisStageSeam(unittest.TestCase):
    """Decision: new stages/campaign_analysis/ with the auto-discovery
    seam. Ships empty — Strix provider lands Phase 3."""

    def test_providers_empty_by_default(self):
        from stages.campaign_analysis.providers import (
            PROVIDERS,
            discover_providers,
        )

        self.assertEqual(PROVIDERS, ())
        self.assertEqual(discover_providers(), ())

    def test_run_request_shape(self):
        from stages.campaign_analysis.base import (
            EXIT_BUDGET_EXCEEDED,
            EXIT_CLEAN,
            EXIT_SCOPE_VIOLATION,
            RunProvider,
            RunRequest,
            RunTarget,
        )

        req = RunRequest(
            run_id=__import__("uuid").uuid4(),
            provider="strix",
            targets=(
                RunTarget(kind="url", value="https://example.com",
                          scope_host="example.com"),
            ),
        )
        self.assertEqual(req.provider, "strix")
        self.assertEqual(req.enable_exploit_poc, False)  # safe default
        self.assertEqual(req.mcp_allowlist, ())
        # Exit-code constants exported.
        self.assertEqual(EXIT_CLEAN, 0)
        self.assertEqual(EXIT_BUDGET_EXCEEDED, 3)
        self.assertEqual(EXIT_SCOPE_VIOLATION, 5)
        # Protocol is runtime-checkable.
        self.assertTrue(hasattr(RunProvider, "run"))


class StrixManifestShape(unittest.TestCase):
    """The examples/ai-providers/strix.manifest.json manifest must
    carry provider_type='run' + schema_version=2 and the knob
    defaults the operator can rely on."""

    def test_manifest_shape(self):
        import json

        manifest_path = (
            ROOT / "examples" / "ai-providers" / "strix.manifest.json"
        )
        m = json.loads(manifest_path.read_text())

        self.assertEqual(m["slug"], "strix")
        self.assertEqual(m["schema_version"], 2)
        self.assertEqual(m["provider_type"], "run")
        self.assertEqual(m["kind"], "ai_provider")

        md = m["metadata"]
        self.assertEqual(md["runner_type"], "strix")
        self.assertEqual(md["strix_enable_exploit_poc"], False)
        self.assertEqual(md["strix_mcp_allowlist"], [])
        self.assertEqual(md["strix_enable_recon_fusion"], True)
        self.assertGreaterEqual(float(md["strix_default_budget_usd"]), 1.0)

        # Operator correction: rengine overrides Strix's native `deep`
        # default to `standard` so a stray scan can't burn hours.
        self.assertEqual(md["strix_default_scan_mode"], "standard")
        self.assertEqual(md["strix_cli_native_default_scan_mode"], "deep")
        # Per-agent turn cap below Strix's own 500 ceiling.
        self.assertLess(md["strix_default_max_turns"], 500)
        self.assertEqual(md["strix_cli_native_default_max_turns"], 500)
        # strix_runs/ is where resume + post-run parsing reads from.
        self.assertIn("strix_runs_volume", md)

        # UI block the Phase 4 provider card renders from. No Strix
        # web route exists — rengine builds the view in Phase 4.
        self.assertIn("ui", md)
        self.assertEqual(md["ui"]["tier"], "premium")
        self.assertNotIn("route", md["ui"])
        self.assertIn("card_cta_label", md["ui"])
        # Phase 0.5 pending marker — scope + exploit safety claims
        # are only fully backed once the three Strix PRs merge.
        self.assertTrue(md["ui"]["safety_pending_phase_0_5"])
        # Safety block is a STRUCTURED object, not a flat list — so
        # the UI can render per-claim status pills instead of a vague
        # bullet list that reads as "all guaranteed today".
        self.assertIsInstance(md["ui"]["safety"], dict)
        self.assertEqual(
            md["ui"]["safety"]["scope_enforcement"], "pending_0_5"
        )
        self.assertEqual(md["ui"]["safety"]["exploits"], "pending_0_5")
        self.assertEqual(md["ui"]["safety"]["audit_log"], "hard")

    def test_manifest_documents_v1_8_gaps(self):
        import json

        manifest_path = (
            ROOT / "examples" / "ai-providers" / "strix.manifest.json"
        )
        m = json.loads(manifest_path.read_text())
        notes = m["metadata"]["notes"]
        # Each Phase-0 gap we can't close without a Strix PR is
        # documented in the manifest so operators reading it in the
        # UI see the limitation.
        self.assertIn("scope_allowlist_flag_missing_in_v1_8", notes)
        self.assertIn("exploit_poc_flag_missing_in_v1_8", notes)
        self.assertIn("progress_stream_jsonl_pending", notes)
        # Operator corrections from 2026-12-29 mid-turn update.
        self.assertIn("no_strix_runs_web_route", notes)
        self.assertIn("max_runtime_rengine_side_only", notes)
        self.assertIn("fail_on_is_exit_code_only", notes)
        self.assertIn("strix_runs_dir_is_the_sink", notes)
        self.assertIn("self_update_commands_are_denylisted", notes)


class AlembicSingleHead(unittest.TestCase):
    """`alembic heads` must print exactly one line after Phase 1
    and remain exactly one line as later phases add migrations.

    Collision-safe head tracing: when two files share a revision id
    (pre-existing on main — see Phase 1 migration docstring), treat
    them as one node and UNION their down_revisions. Mirrors what
    alembic does, and lets this test survive the main-branch
    collision backlog until the fix(alembic) ticket cleans them up.

    We parse the migration files directly instead of invoking alembic
    so this test passes in environments without the alembic+sqlmodel
    dependency chain (same env-skip pattern as the SQLModel tests).
    """

    def test_single_head_after_phase_1(self):
        import re

        versions_dir = ROOT / "alembic" / "versions"
        # dict[rev_id] = list of down lists, one per file sharing the id
        revs: dict[str, list[list[str]]] = {}
        for f in sorted(versions_dir.iterdir()):
            if not f.name.endswith(".py"):
                continue
            txt = f.read_text()
            rev_m = re.search(
                r'^revision\s*(?::\s*str)?\s*=\s*["\']([a-f0-9]+)["\']',
                txt,
                re.M,
            )
            if not rev_m:
                continue
            down_block = re.search(
                r"^down_revision[^=]*=\s*(.+?)"
                r"(?=\nbranch_labels|\ndepends_on|\nrevision\s*(?::\s*str)?\s*=)",
                txt,
                re.M | re.S,
            )
            downs = (
                re.findall(r'["\']([a-f0-9]+)["\']', down_block.group(1))
                if down_block
                else []
            )
            revs.setdefault(rev_m.group(1), []).append(downs)

        all_downs: set[str] = set()
        for downs_list in revs.values():
            for downs in downs_list:
                all_downs.update(downs)
        heads = sorted(r for r in revs if r not in all_downs)

        # Phase 1 merge revision e0f1a2b3c4d5 merges all 4 pre-Phase-1
        # heads; f1a2b3c4d5e6 ledger guardrails stacks on top. Later
        # phases extend the chain — this test asserts the terminal
        # count is 1, NOT a specific id, so Phase 2's view_port
        # migration doesn't regress it.
        self.assertEqual(
            len(heads),
            1,
            f"Expected exactly one head, got {heads}",
        )


@unittest.skipUnless(HAS_SQLMODEL, "sqlmodel not installed")
class AiLedgerGuardrails(unittest.TestCase):
    """Decision D ledger guardrails — the four columns the cost
    dashboard depends on. Added by f1a2b3c4d5e6 migration."""

    def test_ai_connection_has_is_local(self):
        from shared.models.ai import AiConnection

        fields = AiConnection.model_fields
        self.assertIn("is_local", fields)
        self.assertEqual(fields["is_local"].default, False)

    def test_ai_connection_has_price_provenance(self):
        from shared.models.ai import AiConnection

        fields = AiConnection.model_fields
        self.assertIn("price_source", fields)
        self.assertIn("price_effective_at", fields)
        # Nullable — pre-Phase-1 rows read as NULL == "unknown source".
        self.assertIsNone(fields["price_source"].default)
        self.assertIsNone(fields["price_effective_at"].default)

    def test_ai_price_has_effective_at_and_source(self):
        from shared.models.ai import AiPrice

        fields = AiPrice.model_fields
        self.assertIn("effective_at", fields)
        self.assertIn("source", fields)

    def test_ai_call_price_fields_nullable(self):
        """Guardrail 1: nullable prices — NULL != 0 so sums can tell
        'unknown' apart from 'zero'. Confirmed by schema inspection
        in the audit, asserted here so a future refactor can't
        silently flip to NOT NULL."""
        from shared.models.ai import AiCall

        fields = AiCall.model_fields
        # None default + Optional type = nullable column.
        self.assertIsNone(fields["cost_usd"].default)
        self.assertIsNone(fields["input_per_mtok"].default)
        self.assertIsNone(fields["output_per_mtok"].default)


@unittest.skipUnless(
    HAS_HTTPX and HAS_SQLMODEL,
    "httpx/sqlmodel not installed — shared.services.ai pulls sqlmodel at import",
)
class AtomicChatDiscoveryExtension(unittest.TestCase):
    """local_discovery was already covering LM Studio / Ollama /
    llama.cpp. Phase 1 added AtomicChat (port 1337)."""

    def test_default_candidates_include_atomic_chat(self):
        from shared.services.ai.local_discovery import DEFAULT_CANDIDATES

        self.assertIn("http://host.docker.internal:1337/v1", DEFAULT_CANDIDATES)
        self.assertIn("http://localhost:1337/v1", DEFAULT_CANDIDATES)

    def test_server_hint_identifies_atomic_chat_by_port(self):
        from shared.services.ai.local_discovery import _server_hint

        import httpx

        empty = httpx.Headers({})
        self.assertEqual(
            _server_hint("http://localhost:1337/v1", empty), "AtomicChat"
        )
        self.assertEqual(
            _server_hint("http://localhost:11434/v1", empty), "Ollama"
        )
        self.assertEqual(
            _server_hint("http://localhost:1234/v1", empty), "LM Studio"
        )

    def test_server_hint_identifies_atomic_by_header(self):
        from shared.services.ai.local_discovery import _server_hint

        import httpx

        headers = httpx.Headers({"server": "AtomicChat/3.0"})
        # Non-standard port — fall through to header detection.
        self.assertEqual(
            _server_hint("http://localhost:9999/v1", headers), "AtomicChat"
        )


if __name__ == "__main__":
    unittest.main()
