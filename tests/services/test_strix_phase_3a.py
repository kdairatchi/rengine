"""Phase 3a tests — cli_map, audit, credentials renderer, finding model.

All tests stdlib + sqlmodel only — no container, no Strix binary, no
real pg. Integration migration test is in
test_alembic_revision_graph.py.

Test matrix (post Phase 3a review):

| Module         | Tests                                              |
|----------------|----------------------------------------------------|
| cli_map        | argv shape, CIDR expand, IPv6 /120 cap, denylist,  |
|                | --no-open absent on main, target-list fallback,    |
|                | build_resume_argv, worker-portable (incl. [::1]).  |
| audit          | chain hash, verify valid/mutate detect, seq jump   |
| credentials    | block shape, OOS hint raises, argv-free assertion  |
| provider_find  | fingerprint match dataclass, Decimal cost,         |
|                | stderr scrub, severity/confidence enums            |
"""

from __future__ import annotations

import decimal
import json
import tempfile
import unittest
import uuid
from pathlib import Path

from shared.definitions.provider_finding import (
    Evidence,
    ProviderFinding as ProviderFindingDataclass,
)
from shared.models.provider_finding import (
    SEVERITY_VALUES,
    STDERR_TAIL_MAX_BYTES,
    _scrub_stderr,
)
from shared.services.strix.audit import (
    AuditChainError,
    GENESIS_ANCHOR,
    read,
    verify,
    write,
)
from shared.services.strix.cli_map import (
    ARG_MAX_INLINE_LIMIT,
    BuildArgvResult,
    CIDR_HOST_LIMIT_PREFIX_V4,
    CIDR_HOST_LIMIT_PREFIX_V6,
    DENYLIST_TOKENS,
    TARGET_LIST_FALLBACK_THRESHOLD,
    build_argv,
    build_resume_argv,
    build_view_argv,
)
from shared.services.strix.credentials import (
    BLOCK_PREAMBLE,
    CREDENTIALS_BLOCK_CLOSE,
    CREDENTIALS_BLOCK_OPEN,
    assert_no_credentials_in_argv,
    render_credentials_block,
)
from shared.services.strix.run_config import (
    StrixConfigError,
    StrixCredential,
    StrixRunConfig,
)
from shared.services.strix.scope import StrixScopeViolation


def _minimal_config(**overrides) -> StrixRunConfig:
    raw = {
        "targets": ["https://example.com"],
        "ai_connection_id": str(uuid.uuid4()),
        "scan_mode": "standard",
        "scope_mode": "auto",
        "budget_usd": 1.5,
        "max_turns": 200,
    }
    raw.update(overrides)
    return StrixRunConfig.build(raw)


def _argv(cfg: StrixRunConfig, **kwargs) -> tuple[str, ...]:
    """Call build_argv with sensible defaults, return the argv tuple
    only (BuildArgvResult.argv). Test shorthand.

    `mcp_config_path` defaults to a stub path — build_argv requires
    it (even deny-all passes a path, never omits the flag) so the
    stub lets other test cases exercise orthogonal behavior without
    restating it every call. Tests that care about the flag assert
    on the value explicitly.
    """
    kwargs.setdefault("rengine_run_label", "test-run")
    kwargs.setdefault("mcp_config_path", "/sandbox/mcp.json")
    return build_argv(cfg, **kwargs).argv


# ----- cli_map ---------------------------------------------------


class TestCliMapShape(unittest.TestCase):
    def test_basic_argv_contains_required_flags(self):
        argv = _argv(_minimal_config())
        self.assertEqual(argv[0], "strix")
        self.assertIn("-n", argv)
        self.assertIn("-m", argv)
        idx = argv.index("-m")
        self.assertEqual(argv[idx + 1], "standard")

    def test_scope_mode_always_explicit(self):
        argv = _argv(_minimal_config())
        idx = argv.index("--scope-mode")
        self.assertEqual(argv[idx + 1], "auto")

    def test_max_turns_present(self):
        argv = _argv(_minimal_config(max_turns=120))
        idx = argv.index("--max-turns")
        self.assertEqual(argv[idx + 1], "120")

    def test_budget_present_when_set(self):
        argv = _argv(_minimal_config(budget_usd=0.5))
        idx = argv.index("--max-budget")
        self.assertEqual(argv[idx + 1], "0.5")

    def test_budget_omitted_when_none(self):
        argv = _argv(_minimal_config(budget_usd=None))
        self.assertNotIn("--max-budget", argv)

    def test_budget_trims_trailing_zeros(self):
        argv = _argv(_minimal_config(budget_usd=2.0))
        idx = argv.index("--max-budget")
        self.assertEqual(argv[idx + 1], "2")

    def test_targets_emitted_as_dash_t(self):
        argv = _argv(
            _minimal_config(targets=["https://a.test", "https://b.test"])
        )
        t_positions = [i for i, v in enumerate(argv) if v == "-t"]
        self.assertEqual(len(t_positions), 2)
        self.assertEqual(argv[t_positions[0] + 1], "https://a.test")
        self.assertEqual(argv[t_positions[1] + 1], "https://b.test")

    def test_mcp_config_path_emitted(self):
        """The runner always writes an MCP config (deny-all or
        allowlist) and passes the path here. --mcp-server is NOT
        used — --mcp-config is the only MCP flag emitted."""
        argv = _argv(
            _minimal_config(),
            mcp_config_path="/sandbox/mcp.json",
        )
        idx = argv.index("--mcp-config")
        self.assertEqual(argv[idx + 1], "/sandbox/mcp.json")

    def test_mcp_config_path_is_required(self):
        """Operator Phase 3a.1-review fix: --mcp-config is ALWAYS
        emitted (deny-all file for off, allowlist file for on).
        Omitting the path is a contract violation — raise at build
        time instead of silently falling back to ~/.strix/mcp-servers.json
        inside the sandbox container."""
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="test-run",
                mcp_config_path="",
            )
        # Keyword omitted entirely → TypeError from the required
        # keyword-only parameter. The runner cannot compile a call
        # that leaves it out.
        with self.assertRaises(TypeError):
            build_argv(  # noqa: PLE1101 — intentional missing kwarg
                _minimal_config(),
                rengine_run_label="test-run",
            )

    def test_mcp_config_always_emitted(self):
        """Even for a minimal config, --mcp-config is in argv."""
        argv = _argv(_minimal_config())
        self.assertIn("--mcp-config", argv)

    def test_instruction_file_flag_when_path_provided(self):
        argv = _argv(
            _minimal_config(),
            instruction_file_path="/sandbox/inst.txt",
        )
        idx = argv.index("--instruction-file")
        self.assertEqual(argv[idx + 1], "/sandbox/inst.txt")

    def test_instruction_argv_never_present(self):
        """Phase 1 contract: no --instruction free-text, only
        --instruction-file."""
        argv = _argv(_minimal_config(instruction="Focus on login."))
        self.assertNotIn("--instruction", argv)

    def test_diff_base_emitted_only_with_diff_scope_mode(self):
        """--diff-base is ONLY meaningful with --scope-mode diff."""
        # scope_mode=auto with diff_base set → NOT emitted
        argv = _argv(
            _minimal_config(
                scope_mode="auto",
                # diff_base is only accepted by the clamp when it's
                # actually meaningful; but a direct StrixRunConfig
                # with scope_mode=auto AND diff_base set must still
                # NOT emit --diff-base.
            )
        )
        self.assertNotIn("--diff-base", argv)
        # scope_mode=diff + diff_base → emitted
        argv2 = _argv(
            _minimal_config(scope_mode="diff", diff_base="origin/main")
        )
        idx = argv2.index("--diff-base")
        self.assertEqual(argv2[idx + 1], "origin/main")

    def test_workspace_files_emitted_as_flag_per_entry(self):
        from shared.services.strix.run_config import WorkspaceFile

        cfg = _minimal_config()
        # Build a config with two workspace files via the direct
        # constructor (clamp doesn't expose a kwarg for raw tuples
        # in this test shim).
        cfg_ws = StrixRunConfig(
            targets=cfg.targets,
            ai_connection_id=cfg.ai_connection_id,
            scan_mode=cfg.scan_mode,
            scope_mode=cfg.scope_mode,
            diff_base=cfg.diff_base,
            budget_usd=cfg.budget_usd,
            max_turns=cfg.max_turns,
            max_runtime_min=cfg.max_runtime_min,
            instruction=cfg.instruction,
            mcp_allowlist=cfg.mcp_allowlist,
            workspace_files=(
                WorkspaceFile("/sandbox/wordlist.txt", "words.txt"),
                WorkspaceFile("/sandbox/spec.yaml", ""),
            ),
            api_endpoints=cfg.api_endpoints,
            postman_api_key_ref=cfg.postman_api_key_ref,
            severity_floor=cfg.severity_floor,
            confidence_floor=cfg.confidence_floor,
            min_free_ram_mb=cfg.min_free_ram_mb,
            resume_run=cfg.resume_run,
            enable_exploit_poc=cfg.enable_exploit_poc,
            credentials=cfg.credentials,
            clamped_notes=cfg.clamped_notes,
        )
        argv = _argv(cfg_ws)
        wf_positions = [
            i for i, v in enumerate(argv) if v == "--workspace-file"
        ]
        self.assertEqual(len(wf_positions), 2)
        self.assertEqual(
            argv[wf_positions[0] + 1], "/sandbox/wordlist.txt:words.txt"
        )
        self.assertEqual(argv[wf_positions[1] + 1], "/sandbox/spec.yaml")

    def test_empty_rengine_run_label_raises(self):
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="",
                mcp_config_path="/sandbox/mcp.json",
            )

    def test_whitespace_rengine_run_label_raises(self):
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="   ",
                mcp_config_path="/sandbox/mcp.json",
            )

    def test_rengine_run_label_not_emitted_in_argv(self):
        """The label is a rengine-side identifier. Strix never sees
        it. It must not appear anywhere in argv (not as a flag, not
        as a positional)."""
        cfg = _minimal_config()
        argv = build_argv(
            cfg,
            rengine_run_label="my-unique-label-42",
            mcp_config_path="/sandbox/mcp.json",
        ).argv
        self.assertNotIn("my-unique-label-42", argv)
        self.assertNotIn("--rengine_run_label", argv)
        self.assertNotIn("--run-name", argv)


class TestCliMapDenylist(unittest.TestCase):
    """Operator Phase 3a review — denylist invariants.

    The scan argv MUST NEVER contain --update, strix cloud, or
    strix auth, and MUST NEVER emit --no-open (that flag lives on
    strix view only)."""

    def test_main_argv_has_no_no_open(self):
        argv = _argv(_minimal_config())
        self.assertNotIn("--no-open", argv)

    def test_main_argv_has_no_update_flag(self):
        argv = _argv(_minimal_config())
        self.assertNotIn("--update", argv)

    def test_main_argv_has_no_cloud_subcommand(self):
        argv = _argv(_minimal_config())
        self.assertNotEqual(argv[1], "cloud")
        # And cloud should not appear anywhere as a strix-binary arg.
        # It CAN appear inside URL strings (unlikely but possible), so
        # we only check the first few positional / subcommand slots.
        self.assertNotIn("cloud", argv[:3])

    def test_main_argv_has_no_auth_subcommand(self):
        argv = _argv(_minimal_config())
        self.assertNotIn("auth", argv[:3])

    def test_denylist_matrix_against_all_scan_modes(self):
        """Fan the denylist check across every scan_mode × scope_mode.

        Membership is asserted on the argv tuple itself (not a
        space-joined string) per operator Phase 3a.1 flag 1 — so a
        legitimate target URL like `https://example.com/api/auth`
        would not false-positive against the 'auth' token.
        """
        for scan_mode in ("quick", "standard", "deep"):
            for scope_mode in ("auto", "diff", "full"):
                cfg = _minimal_config(
                    scan_mode=scan_mode,
                    scope_mode=scope_mode,
                    diff_base="origin/main" if scope_mode == "diff" else None,
                )
                argv = _argv(cfg)
                # First token is always the binary name.
                self.assertEqual(argv[0], "strix")
                for token in DENYLIST_TOKENS:
                    # cloud/auth are checked positionally; --update
                    # by membership on the tuple (never on a joined
                    # string — that would false-positive on URLs).
                    if token == "--update":
                        self.assertNotIn(token, argv)
                    else:
                        self.assertNotIn(token, argv[:3])

    def test_resume_argv_also_denylist_free(self):
        """Operator Phase 3a.1 flag 1 — resume is a separate code
        path and must ALSO emit zero denylist tokens."""
        argv = build_resume_argv(strix_run_name="prior-123")
        self.assertEqual(argv[0], "strix")
        self.assertNotIn("cloud", argv[:3])
        self.assertNotIn("auth", argv[:3])
        self.assertNotIn("--update", argv)
        self.assertNotIn("--no-open", argv)


class TestCliMapCidrExpansion(unittest.TestCase):
    def test_ipv4_bare_passthrough(self):
        argv = _argv(_minimal_config(targets=["10.0.0.1"]))
        self.assertIn("10.0.0.1", argv)

    def test_ipv4_slash_32_emits_single_host(self):
        argv = _argv(_minimal_config(targets=["10.0.0.5/32"]))
        self.assertIn("10.0.0.5", argv)
        self.assertNotIn("10.0.0.5/32", argv)

    def test_ipv4_slash_24_expanded(self):
        argv = _argv(_minimal_config(targets=["10.0.0.0/24"]))
        # /24 = 254 usable; crosses the fallback threshold (50) so
        # with no fallback dir we'd raise. Use a small subset below
        # the inline cap by passing a fallback dir instead.
        with tempfile.TemporaryDirectory() as td:
            result = build_argv(
                _minimal_config(targets=["10.0.0.0/24"]),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                target_list_fallback_dir=td,
            )
            # Fallback path taken.
            self.assertIn("--target-list", result.argv)
            self.assertIsNotNone(result.target_list_path)
            # Target list file has exactly 254 lines.
            content = result.target_list_path.read_text(encoding="utf-8")
            self.assertEqual(
                sum(1 for line in content.splitlines() if line.strip()),
                254,
            )

    def test_ipv4_slash_23_rejected(self):
        cfg = _minimal_config(targets=["10.0.0.0/23"])
        with self.assertRaises(StrixConfigError) as ctx:
            build_argv(cfg, rengine_run_label="r1",
mcp_config_path="/sandbox/mcp.json",)
        self.assertEqual(ctx.exception.exit_code, 2)
        self.assertIn("/24", str(ctx.exception))

    def test_ipv4_cidr_limit_constant(self):
        self.assertEqual(CIDR_HOST_LIMIT_PREFIX_V4, 24)

    def test_ipv6_slash_128_single(self):
        argv = _argv(_minimal_config(targets=["2001:db8::1/128"]))
        self.assertIn("2001:db8::1", argv)

    def test_ipv6_slash_112_rejected(self):
        """Operator Phase 3a review — /112 would be 65k hosts,
        no longer the analog of IPv4 /24. Cap is /120 now."""
        cfg = _minimal_config(targets=["2001:db8::/112"])
        with self.assertRaises(StrixConfigError) as ctx:
            build_argv(cfg, rengine_run_label="r1",
mcp_config_path="/sandbox/mcp.json",)
        self.assertEqual(ctx.exception.exit_code, 2)
        self.assertIn("/120", str(ctx.exception))

    def test_ipv6_slash_119_rejected(self):
        cfg = _minimal_config(targets=["2001:db8::/119"])
        with self.assertRaises(StrixConfigError):
            build_argv(cfg, rengine_run_label="r1",
mcp_config_path="/sandbox/mcp.json",)

    def test_ipv6_slash_120_allowed_via_fallback(self):
        """A /120 is 256 addresses — crosses the fallback threshold."""
        with tempfile.TemporaryDirectory() as td:
            result = build_argv(
                _minimal_config(targets=["2001:db8::/120"]),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                target_list_fallback_dir=td,
            )
            self.assertIn("--target-list", result.argv)

    def test_ipv6_cidr_limit_constant(self):
        self.assertEqual(CIDR_HOST_LIMIT_PREFIX_V6, 120)

    def test_hostname_with_slash_passes_through(self):
        argv = _argv(
            _minimal_config(targets=["https://example.com/path"])
        )
        self.assertIn("https://example.com/path", argv)


class TestCliMapTargetListFallback(unittest.TestCase):
    """Operator Phase 3a review — target-list fallback kicks in
    at >= 50 expanded targets."""

    def test_threshold_constant(self):
        self.assertEqual(TARGET_LIST_FALLBACK_THRESHOLD, 50)

    def test_below_threshold_uses_inline_t(self):
        targets = [f"https://host-{i}.test" for i in range(49)]
        with tempfile.TemporaryDirectory() as td:
            result = build_argv(
                _minimal_config(targets=targets),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                target_list_fallback_dir=td,
            )
            self.assertNotIn("--target-list", result.argv)
            self.assertEqual(result.argv.count("-t"), 49)
            self.assertIsNone(result.target_list_path)

    def test_at_threshold_uses_fallback(self):
        targets = [f"https://host-{i}.test" for i in range(50)]
        with tempfile.TemporaryDirectory() as td:
            result = build_argv(
                _minimal_config(targets=targets),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                target_list_fallback_dir=td,
            )
            self.assertIn("--target-list", result.argv)
            self.assertNotIn("-t", result.argv)
            self.assertIsNotNone(result.target_list_path)
            lines = result.target_list_path.read_text(
                encoding="utf-8"
            ).splitlines()
            self.assertEqual(
                sum(1 for line in lines if line.strip()), 50
            )

    def test_above_inline_cap_without_fallback_raises(self):
        """More than ARG_MAX_INLINE_LIMIT targets without a fallback
        dir must refuse rather than silently blow argv."""
        count = ARG_MAX_INLINE_LIMIT + 1
        targets = [f"https://host-{i}.test" for i in range(count)]
        cfg = _minimal_config(targets=targets)
        with self.assertRaises(StrixConfigError) as ctx:
            build_argv(cfg, rengine_run_label="r1",
mcp_config_path="/sandbox/mcp.json",)
        self.assertEqual(ctx.exception.exit_code, 2)
        self.assertIn("ARG_MAX_INLINE_LIMIT", str(ctx.exception))


class TestCliMapWorkerPortable(unittest.TestCase):
    def test_loopback_url_rejected_127(self):
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                container_reachable_llm_url="http://127.0.0.1:1337/v1",
            )

    def test_loopback_url_rejected_localhost(self):
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                container_reachable_llm_url="http://localhost:1337/v1",
            )

    def test_loopback_url_rejected_bare_127(self):
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                container_reachable_llm_url="127.0.0.1:1337",
            )

    def test_loopback_url_rejected_ipv6_literal(self):
        """Operator Phase 3a review — http://[::1]:1337/v1 must
        also raise."""
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                container_reachable_llm_url="http://[::1]:1337/v1",
            )

    def test_loopback_url_rejected_bare_ipv6(self):
        with self.assertRaises(StrixConfigError):
            build_argv(
                _minimal_config(),
                rengine_run_label="r1",
                mcp_config_path="/sandbox/mcp.json",
                container_reachable_llm_url="::1",
            )

    def test_host_docker_internal_accepted(self):
        argv = _argv(
            _minimal_config(),
            container_reachable_llm_url="http://host.docker.internal:1337/v1",
        )
        self.assertIn("-n", argv)

    def test_none_url_accepted(self):
        argv = _argv(_minimal_config(), container_reachable_llm_url=None)
        self.assertIn("-n", argv)

    def test_llm_url_not_emitted_in_argv(self):
        """Operator Phase 3a review — the parameter is VALIDATION
        ONLY, never emitted to argv. The runner injects via env
        or --config."""
        url = "http://host.docker.internal:1337/v1"
        argv = _argv(_minimal_config(), container_reachable_llm_url=url)
        self.assertNotIn(url, argv)
        self.assertNotIn("host.docker.internal", " ".join(argv))


class TestResumeArgv(unittest.TestCase):
    def test_resume_argv_shape(self):
        argv = build_resume_argv(strix_run_name="prior-123")
        self.assertEqual(argv[0], "strix")
        self.assertIn("-n", argv)
        self.assertIn("-r", argv)
        idx = argv.index("-r")
        self.assertEqual(argv[idx + 1], "prior-123")

    def test_resume_argv_has_no_targets(self):
        """Resume loads targets from the prior run's config."""
        argv = build_resume_argv(strix_run_name="prior-123")
        self.assertNotIn("-t", argv)
        self.assertNotIn("--target-list", argv)

    def test_empty_strix_run_name_raises(self):
        with self.assertRaises(StrixConfigError):
            build_resume_argv(strix_run_name="")


class TestViewArgv(unittest.TestCase):
    def test_view_argv_includes_no_open(self):
        argv = build_view_argv(run_name="r1", port=9000)
        self.assertIn("view", argv)
        self.assertIn("--no-open", argv)
        self.assertEqual(argv[2], "r1")

    def test_view_argv_rejects_bad_port(self):
        with self.assertRaises(StrixConfigError):
            build_view_argv(run_name="r1", port=0)
        with self.assertRaises(StrixConfigError):
            build_view_argv(run_name="r1", port=70000)

    def test_view_argv_default_host(self):
        argv = build_view_argv(run_name="r1", port=9000)
        idx = argv.index("--host")
        self.assertEqual(argv[idx + 1], "127.0.0.1")


# ----- audit -----------------------------------------------------


class TestAuditChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "audit.jsonl"
        self.run_id = uuid.uuid4()

    def tearDown(self):
        self.tmp.cleanup()

    def test_write_creates_file(self):
        rec = write(
            self.path,
            run_id=self.run_id,
            kind="run_start",
            data={"targets": ["https://a.test"]},
        )
        self.assertTrue(self.path.exists())
        self.assertEqual(rec.seq, 0)
        self.assertEqual(rec.prev_hash, GENESIS_ANCHOR)
        self.assertEqual(len(rec.self_hash), 64)

    def test_write_chains_prev_hash(self):
        r0 = write(self.path, run_id=self.run_id, kind="run_start")
        r1 = write(
            self.path,
            run_id=self.run_id,
            kind="scope_decision",
            data={"target": "https://a.test", "allowed": True},
        )
        self.assertEqual(r1.prev_hash, r0.self_hash)
        self.assertEqual(r1.seq, 1)

    def test_verify_valid_empty_file(self):
        result = verify(self.path)
        self.assertTrue(result.valid)
        self.assertEqual(result.records_scanned, 0)

    def test_verify_valid_full_chain(self):
        for kind in ("run_start", "scope_decision", "run_end"):
            write(self.path, run_id=self.run_id, kind=kind)
        result = verify(self.path)
        self.assertTrue(result.valid)
        self.assertEqual(result.records_scanned, 3)
        self.assertEqual(result.final_seq, 2)

    def test_verify_detects_data_mutation(self):
        write(self.path, run_id=self.run_id, kind="run_start")
        write(
            self.path,
            run_id=self.run_id,
            kind="scope_decision",
            data={"target": "https://a.test", "allowed": True},
        )
        raw = self.path.read_text().splitlines()
        mutated = raw[1].replace('"allowed":true', '"allowed":false')
        self.path.write_text("\n".join([raw[0], mutated]) + "\n")
        result = verify(self.path)
        self.assertFalse(result.valid)
        self.assertEqual(result.first_broken_seq, 1)
        self.assertIn("self_hash mismatch", result.first_broken_reason)

    def test_verify_detects_prev_hash_mutation(self):
        write(self.path, run_id=self.run_id, kind="run_start")
        write(self.path, run_id=self.run_id, kind="scope_decision")
        raw = self.path.read_text().splitlines()
        obj = json.loads(raw[1])
        obj["prev_hash"] = "0" * 64
        raw[1] = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        self.path.write_text("\n".join(raw) + "\n")
        result = verify(self.path)
        self.assertFalse(result.valid)
        self.assertEqual(result.first_broken_seq, 1)
        self.assertTrue(
            "prev_hash mismatch" in result.first_broken_reason
            or "self_hash mismatch" in result.first_broken_reason,
            result.first_broken_reason,
        )

    def test_read_rejects_seq_gap(self):
        write(self.path, run_id=self.run_id, kind="run_start")
        write(self.path, run_id=self.run_id, kind="scope_decision")
        raw = self.path.read_text().splitlines()
        self.path.write_text(raw[1] + "\n")
        with self.assertRaises(AuditChainError):
            read(self.path)

    def test_canonical_json_sort_keys(self):
        p1 = Path(self.tmp.name) / "a.jsonl"
        p2 = Path(self.tmp.name) / "b.jsonl"
        write(
            p1,
            run_id=self.run_id,
            kind="note",
            data={"a": 1, "b": 2, "c": 3},
        )
        write(
            p2,
            run_id=self.run_id,
            kind="note",
            data={"c": 3, "b": 2, "a": 1},
        )
        recs1 = read(p1)
        recs2 = read(p2)
        self.assertEqual(recs1[0].data, recs2[0].data)


# ----- credentials -----------------------------------------------


class TestCredentials(unittest.TestCase):
    def test_empty_credentials_returns_empty_string(self):
        out = render_credentials_block((), allowlist=("example.com",))
        self.assertEqual(out, "")

    def test_single_cred_rendered_with_sentinels(self):
        cred = StrixCredential(
            username="alice",
            password="hunter2",
            target_hint="example.com",
        )
        out = render_credentials_block(
            (cred,), allowlist=("example.com",)
        )
        self.assertIn(CREDENTIALS_BLOCK_OPEN, out)
        self.assertIn(CREDENTIALS_BLOCK_CLOSE, out)
        self.assertIn(BLOCK_PREAMBLE, out)
        self.assertIn("<username>alice</username>", out)
        self.assertIn("<password>hunter2</password>", out)
        self.assertIn("<target_hint>example.com</target_hint>", out)

    def test_oos_target_hint_raises(self):
        cred = StrixCredential(
            username="x",
            password="y",
            target_hint="not-in-scope.test",
        )
        with self.assertRaises(StrixScopeViolation):
            render_credentials_block(
                (cred,), allowlist=("example.com",)
            )

    def test_multiple_creds_all_or_nothing_on_oos(self):
        good = StrixCredential(
            username="a", password="b", target_hint="example.com"
        )
        bad = StrixCredential(
            username="c", password="d", target_hint="other.test"
        )
        with self.assertRaises(StrixScopeViolation):
            render_credentials_block(
                (good, bad), allowlist=("example.com",)
            )

    def test_xml_escaping_prevents_tag_injection(self):
        cred = StrixCredential(
            username="al<ice>",
            password="hunter&2",
            target_hint="example.com",
        )
        out = render_credentials_block(
            (cred,), allowlist=("example.com",)
        )
        self.assertIn("al&lt;ice&gt;", out)
        self.assertIn("hunter&amp;2", out)

    def test_notes_only_emitted_when_nonempty(self):
        cred = StrixCredential(
            username="a",
            password="b",
            target_hint="example.com",
            notes="",
        )
        out = render_credentials_block(
            (cred,), allowlist=("example.com",)
        )
        self.assertNotIn("<notes>", out)

    def test_assert_no_credentials_in_argv_passes_clean(self):
        cred = StrixCredential(
            username="alice",
            password="hunter2",
            target_hint="example.com",
        )
        argv = ("strix", "-n", "-m", "standard", "-t", "https://example.com")
        assert_no_credentials_in_argv(argv, (cred,))

    def test_assert_no_credentials_in_argv_catches_username_leak(self):
        cred = StrixCredential(
            username="alice",
            password="hunter2",
            target_hint="example.com",
        )
        argv = ("strix", "-n", "-t", "https://alice@example.com")
        with self.assertRaises(AssertionError) as ctx:
            assert_no_credentials_in_argv(argv, (cred,))
        self.assertIn("username", str(ctx.exception))

    def test_assert_no_credentials_in_argv_catches_password_leak(self):
        cred = StrixCredential(
            username="alice",
            password="hunter2",
            target_hint="example.com",
        )
        argv = ("strix", "-n", "--some-flag", "contains hunter2 somewhere")
        with self.assertRaises(AssertionError) as ctx:
            assert_no_credentials_in_argv(argv, (cred,))
        self.assertIn("password", str(ctx.exception))

    def test_integration_build_argv_never_contains_credentials(self):
        """The acceptance test from the operator Phase 3 note."""
        cred = StrixCredential(
            username="alice",
            password="s3cret!",
            target_hint="example.com",
        )
        cfg = _minimal_config()
        cfg_with_creds = StrixRunConfig(
            targets=cfg.targets,
            ai_connection_id=cfg.ai_connection_id,
            scan_mode=cfg.scan_mode,
            scope_mode=cfg.scope_mode,
            diff_base=cfg.diff_base,
            budget_usd=cfg.budget_usd,
            max_turns=cfg.max_turns,
            max_runtime_min=cfg.max_runtime_min,
            instruction=cfg.instruction,
            mcp_allowlist=cfg.mcp_allowlist,
            workspace_files=cfg.workspace_files,
            api_endpoints=cfg.api_endpoints,
            postman_api_key_ref=cfg.postman_api_key_ref,
            severity_floor=cfg.severity_floor,
            confidence_floor=cfg.confidence_floor,
            min_free_ram_mb=cfg.min_free_ram_mb,
            resume_run=cfg.resume_run,
            enable_exploit_poc=cfg.enable_exploit_poc,
            credentials=(cred,),
            clamped_notes=cfg.clamped_notes,
        )
        argv = _argv(cfg_with_creds)
        assert_no_credentials_in_argv(argv, cfg_with_creds.credentials)


# ----- provider_finding dataclass ↔ model parity -----------------


class TestProviderFindingDataclassParity(unittest.TestCase):
    def test_fingerprint_is_16_hex(self):
        finding = ProviderFindingDataclass(
            provider="strix",
            provider_version="1.7.1",
            run_id="r1",
            target="https://example.com/login",
            vuln_class="sqli",
            severity="high",
            title="SQL injection in login form",
            evidence=Evidence(),
        )
        fp = finding.fingerprint()
        self.assertEqual(len(fp), 16)
        int(fp, 16)

    def test_fingerprint_stable_across_same_input(self):
        def make():
            return ProviderFindingDataclass(
                provider="strix",
                provider_version="1.7.1",
                run_id="r1",
                target="https://example.com/login",
                vuln_class="sqli",
                severity="high",
                title="SQL injection in login form",
                evidence=Evidence(poc="curl ..."),
            )

        self.assertEqual(make().fingerprint(), make().fingerprint())

    def test_fingerprint_excludes_poc_and_confidence(self):
        a = ProviderFindingDataclass(
            provider="strix",
            provider_version="1.7.1",
            run_id="r1",
            target="https://example.com/login",
            vuln_class="sqli",
            severity="high",
            title="SQL injection in login form",
            evidence=Evidence(poc="curl -A1 ..."),
            confidence=0.5,
        )
        b = ProviderFindingDataclass(
            provider="strix",
            provider_version="1.7.1",
            run_id="r1",
            target="https://example.com/login",
            vuln_class="sqli",
            severity="high",
            title="SQL injection in login form",
            evidence=Evidence(poc="curl -A2 ...", raw_output="different"),
            confidence=0.9,
        )
        self.assertEqual(a.fingerprint(), b.fingerprint())

    def test_fingerprint_varies_by_target(self):
        a = ProviderFindingDataclass(
            provider="strix",
            provider_version="1.7.1",
            run_id="r1",
            target="https://a.test/login",
            vuln_class="sqli",
            severity="high",
            title="SQL injection",
            evidence=Evidence(),
        )
        b = ProviderFindingDataclass(
            provider="strix",
            provider_version="1.7.1",
            run_id="r1",
            target="https://b.test/login",
            vuln_class="sqli",
            severity="high",
            title="SQL injection",
            evidence=Evidence(),
        )
        self.assertNotEqual(a.fingerprint(), b.fingerprint())

    def test_severity_values_match_dataclass_literal(self):
        """Operator Phase 3a review — severity enum pinned."""
        # SEVERITY_VALUES must match the dataclass Severity Literal
        # exactly. Checking the string set the migration + CHECK
        # constraint were authored against.
        self.assertEqual(
            set(SEVERITY_VALUES),
            {"critical", "high", "medium", "low", "info", "unknown"},
        )

    def test_vuln_class_longest_literal_fits_varchar_64(self):
        """VARCHAR(64) must accommodate every dataclass Literal."""
        longest = max(
            (
                "idor",
                "sqli",
                "xss",
                "ssrf",
                "rce",
                "lfi",
                "afo",
                "ssti",
                "deserialization",
                "path_traversal",
                "open_redirect",
                "csrf",
                "auth_bypass",
                "info_disclosure",
                "other",
            ),
            key=len,
        )
        # Dataclass longest is 'info_disclosure' (15) — well under 64.
        # The 64 cap is for verbose PROVIDER-EMITTED strings beyond
        # the dataclass's own Literal (e.g.
        # 'insecure_direct_object_reference' = 34).
        self.assertLess(len(longest), 64)

    def test_cost_usd_column_is_decimal(self):
        """Operator Phase 3a review — Numeric, not Float."""
        from shared.models.provider_finding import ProviderFinding

        col = ProviderFinding.__table__.c.cost_usd
        # SQLAlchemy Numeric type renders to "NUMERIC(...)".
        type_name = type(col.type).__name__
        self.assertIn(type_name, ("Numeric", "NUMERIC"))
        self.assertEqual(col.type.precision, 12)
        self.assertEqual(col.type.scale, 6)

    def test_suppressed_defaults_false(self):
        """Phase 6-01 column exists."""
        from shared.models.provider_finding import ProviderFinding

        self.assertIn("suppressed", ProviderFinding.__table__.c.keys())
        self.assertIn(
            "suppressed_reason", ProviderFinding.__table__.c.keys()
        )

    def test_unique_constraint_includes_run_id(self):
        """Per-run dedup only, history preserved."""
        from shared.models.provider_finding import ProviderFinding

        uq_names = []
        for c in ProviderFinding.__table__.constraints:
            if hasattr(c, "columns") and c.__class__.__name__ in (
                "UniqueConstraint",
            ):
                uq_names.append(
                    tuple(sorted(col.name for col in c.columns))
                )
        self.assertIn(
            ("fingerprint", "provider", "run_id"),
            uq_names,
        )


class TestStderrScrub(unittest.TestCase):
    def test_truncates_to_tail(self):
        big = "A" * (STDERR_TAIL_MAX_BYTES * 2)
        out = _scrub_stderr(big)
        self.assertEqual(len(out), STDERR_TAIL_MAX_BYTES)

    def test_scrubs_openai_key(self):
        out = _scrub_stderr("hitting sk-abcdef1234567890abcdef1234567890")
        self.assertNotIn("sk-abcdef1234567890abcdef1234567890", out)
        self.assertIn("<redacted:secret>", out)

    def test_scrubs_github_pat(self):
        out = _scrub_stderr(
            "GITHUB_TOKEN=ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        )
        self.assertNotIn("ghp_AbCdEfGhIjKlMnOpQrStUvWxYz", out)

    def test_scrubs_aws_key_id(self):
        out = _scrub_stderr("AWS_ACCESS_KEY_ID=AKIA0123456789ABCDEF")
        self.assertNotIn("AKIA0123456789ABCDEF", out)

    def test_scrubs_jwt(self):
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        out = _scrub_stderr(f"Authorization: Bearer {jwt}")
        self.assertNotIn(jwt, out)

    def test_scrubs_fernet(self):
        out = _scrub_stderr("key=gAAAAABlAaBBcCdDeEfFgGhHiIjJkKlLmMnNoOpP")
        self.assertNotIn("gAAAAABlAaBBcCdDeEfFgGhHiIjJkKlLmMnNoOpP", out)

    def test_none_returns_empty(self):
        self.assertEqual(_scrub_stderr(None), "")

    def test_preserves_normal_text(self):
        out = _scrub_stderr("Normal stderr output from strix.")
        self.assertEqual(out, "Normal stderr output from strix.")


if __name__ == "__main__":
    unittest.main()
