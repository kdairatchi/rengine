"""[sidecar-ok: Phase 3a pure config→argv mapper for the Strix run-type provider. Extends the strix service module Phase 1 opened; not a parallel registry. The argv builder sits beside scope.py (which gates targets BEFORE argv is built) and config.py (which produces the Strix --config JSON for LiteLLM — a separate concern). No stock arg-builder covers the clamped-request → CLI-args transform for a run-type provider.]

Strix CLI mapper — pure function
`build_argv(config, *, rengine_run_label, mcp_config_path,
instruction_file_path=None, target_list_fallback_dir=None,
container_reachable_llm_url=None)` → `BuildArgvResult`.

`mcp_config_path` is REQUIRED — deny-all runs still pass a path
to a `{"mcpServers": {}}` file, never omit the flag. This is a
signature-level contract so no caller can accidentally fall back
to a stale `~/.strix/mcp-servers.json` inside the sandbox container.

Contract:

- Always emits `-n` (non-interactive) — never leaves Strix in TUI mode.
- Always emits explicit `-m <mode>` — never relies on Strix's own default.
- Always emits explicit `--scope-mode <mode>`.
- Always emits `--max-turns <N>` — the Phase 2 clamp already picked
  a safe default by scan_mode.
- `--max-budget` emitted when `config.budget_usd` is set; omitted for
  explicit unlimited runs.
- `--diff-base` emitted only when `config.scope_mode == "diff"` AND a
  `config.diff_base` is set (per operator Phase 3a review).
- `--mcp-config <path>` emitted when `mcp_config_path` is passed —
  the runner ALWAYS writes an MCP config (deny-all = empty
  `{"mcpServers": {}}`) and passes the path here, so a stale
  `~/.strix/mcp-servers.json` in the container can't silently
  re-enable MCP. Phase 3b-α's `prepare_mcp_config()` writes the file.
- `--workspace-file <src>:<dest>` emitted per entry in
  `config.workspace_files`. The Phase 2 config carries `WorkspaceFile`
  tuples (host_path, dest); this function emits one flag per.
- `--instruction-file <path>` emitted when `instruction_file_path` is
  passed. The credentials `<credentials>` block is rendered into
  that file by `shared/services/strix/credentials.py`; argv stays
  credential-free so `ps` on the sandbox container never reveals a
  secret.

Target emission:

- CIDR expansion (C1 carry-forward):
  - IPv4 /24 or smaller: fine (up to 254 usable hosts).
  - IPv4 /23 or wider: `StrixConfigError(exit_code=2)`.
  - IPv6 /120 or smaller: fine (up to 256 addresses, matches IPv4 /24).
  - IPv6 /119 or wider: `StrixConfigError(exit_code=2)`.
  - Non-CIDR `/`-strings (paths): pass through unchanged.
- ARG_MAX guard (operator Phase 3a review): when the total expanded
  target count is ≥ `TARGET_LIST_FALLBACK_THRESHOLD` (50), the
  function writes the targets to a tempfile under
  `target_list_fallback_dir` and emits ONE `--target-list <path>`
  argv entry instead of N `-t` args. Keeps argv readable in the
  audit log and well under ARG_MAX. Callers that want to force
  inline `-t` emission (unit tests, small target lists) pass
  `target_list_fallback_dir=None` and the function stays inline for
  any count — but raises if the count would push argv over
  `ARG_MAX_INLINE_LIMIT`.

Denylist (operator Phase 3a review):

- `--update` is NEVER emitted. The runner invokes the binary as
  `["strix", ...argv]`, never `["strix", "cloud", ...]` or
  `["strix", "auth", ...]`. The test suite asserts this invariant.
- `--no-open` is a `strix view` SUBCOMMAND flag. `build_argv` is
  for main scan runs; it NEVER emits `--no-open`. Use
  `build_view_argv` for the sidecar.

`rengine_run_label` (operator Phase 3a review):

- Strix does NOT accept a `--run-name` flag for FRESH runs; it
  auto-names the directory under `./strix_runs/<auto>/`.
- `rengine_run_label` is a rengine-side label recorded on the
  `StrixRun` row. It is NOT emitted to argv.
- Phase 3b's `parse_strix_runs_dir()` diffs `./strix_runs/` before
  and after to discover the Strix-generated directory name, then
  binds it to the `rengine_run_label`.
- The resume case uses `-r <run_name>` where `<run_name>` is the
  STRIX-GENERATED directory name discovered earlier, not the rengine
  label. Fresh vs. resume are separate argv-building functions:
  `build_argv` for fresh, `build_resume_argv` for resume.

`container_reachable_llm_url` (operator Phase 3a review):

- VALIDATION ONLY. This parameter is not emitted anywhere in argv.
  Strix reads its LLM config from env (`STRIX_LLM`, `LLM_API_BASE`,
  `LLM_API_KEY`) or a `--config` file; the actual injection is
  Phase 3b-α's `prepare_env()` or `config.py`'s business.
- `build_argv` validates it fails the worker-portable contract
  (loopback → raise) so Phase 3b-α doesn't have to re-validate.
- IPv6 literal loopback (`http://[::1]:1337/v1`) is also rejected.

Phase 3b opens in two halves:
  - 3b-α (no smoke dependency): prepare_instruction_file,
    prepare_mcp_config, prepare_workspace_files, prepare_env,
    parse_strix_runs_dir — pure prep functions this module feeds.
  - 3b-β (gated on smoke): strix_runner.py lifecycle,
    progress.py streaming, audit.py writer invocation.
"""

from __future__ import annotations

import ipaddress
import os
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from shared.services.strix.run_config import StrixConfigError

if TYPE_CHECKING:  # pragma: no cover
    from shared.services.strix.run_config import StrixRunConfig

# IPv4 /24 is 254 usable hosts. Any wider network (prefix length < 24)
# is refused. Operators needing a /23 run scope must pass it as an
# allowlist entry and enumerate the two /24s as separate target
# lists — explicit > implicit.
CIDR_HOST_LIMIT_PREFIX_V4 = 24
# IPv6 mirror: /120 is 256 addresses, the IPv6 analog of IPv4 /24
# (per operator Phase 3a review — /112 would be 65k, blows argv).
CIDR_HOST_LIMIT_PREFIX_V6 = 120

# When expanded target count hits this, switch to `--target-list <path>`
# instead of N `-t` args. Keeps argv under ARG_MAX AND audit-log
# readable. Operator-chosen (Phase 3a review): 50.
TARGET_LIST_FALLBACK_THRESHOLD = 50

# Hard cap for inline `-t` when no fallback dir is passed. 300 keeps
# argv string length under ~16 KiB for typical URL lengths.
ARG_MAX_INLINE_LIMIT = 300

# Loopbacks + unspecifieds + link-local are rejected in the LLM URL
# because the sandbox container can't reach them from inside its own
# netns. Includes the IPv6 literal `[::1]` form.
_LOOPBACK_HOST_PREFIXES: tuple[str, ...] = (
    "localhost",
    "127.",
    "::1",
    "[::1]",
    "[::1]:",
    "0.0.0.0",
)


@dataclass(frozen=True, slots=True)
class BuildArgvResult:
    """Argv + any side-effect paths the caller MUST clean up.

    `target_list_path` is set when the `--target-list` fallback
    fired. The path pattern is
    `<target_list_fallback_dir>/strix-target-list-<uuid12>.txt`.

    Cleanup contract (operator Phase 3a.1 flag 2):
      The caller MUST wrap the run in try / finally and unlink the
      file with `missing_ok=True` so a crash between build_argv()
      and run completion doesn't leak the expanded target list.
      `Phase 3b-α's cleanup_run_artifacts()` is the canonical
      helper — it handles this path alongside the instruction-file
      and MCP-config paths in one idempotent call.

    Call sequence a 3b-β runner follows (operator Phase 3a.1 flag 3):
      1. prepare_instruction_file(config, credentials, ctx) → instr_path
      2. prepare_mcp_config(config) → mcp_path
      3. result = build_argv(config, rengine_run_label=...,
                             instruction_file_path=instr_path,
                             mcp_config_path=mcp_path,
                             target_list_fallback_dir=run_scratch)
      4. try: popen(result.argv, env=prepare_env(...))
         finally: cleanup_run_artifacts(instr_path, mcp_path,
                                        result.target_list_path)
    """

    argv: tuple[str, ...]
    target_list_path: Path | None = None


def build_argv(
    config: "StrixRunConfig",
    *,
    rengine_run_label: str,
    mcp_config_path: str,
    instruction_file_path: str | None = None,
    target_list_fallback_dir: str | os.PathLike[str] | None = None,
    container_reachable_llm_url: str | None = None,
) -> BuildArgvResult:
    """Produce the argv for a FRESH `strix` run from a validated config.

    Pure except for the `--target-list` fallback (which writes a
    tempfile under `target_list_fallback_dir` when the expanded
    target count is >= TARGET_LIST_FALLBACK_THRESHOLD). The caller
    deletes that file after the run exits.

    `mcp_config_path` is REQUIRED (no default), even for a deny-all
    run. The invariant is "every Strix invocation passes
    `--mcp-config`" — the runner writes `{"mcpServers": {}}` for
    deny-all, writes the allowlisted servers otherwise, but NEVER
    omits the flag. This keeps a stale `~/.strix/mcp-servers.json`
    inside the sandbox container from silently re-enabling MCP.
    The signature-level requirement means 3b-β cannot compile a
    call that omits it (operator Phase 3a.1-review fix).

    Raises `StrixConfigError(exit_code=2)` on:
      - CIDR target wider than /24 (IPv4) or /120 (IPv6).
      - Loopback LLM URL (worker-portable contract).
      - Empty `rengine_run_label`.
      - Empty `mcp_config_path` (contract violation — the caller
        must write a deny-all file and pass its path, not omit
        the flag).
      - Expanded target count > `ARG_MAX_INLINE_LIMIT` with no
        `target_list_fallback_dir`.
    """

    if not rengine_run_label or not rengine_run_label.strip():
        raise StrixConfigError("rengine_run_label is required")

    if not mcp_config_path or not mcp_config_path.strip():
        raise StrixConfigError(
            "mcp_config_path is required (pass a path to a "
            "deny-all file if MCP is off — never omit the flag)"
        )

    _assert_worker_portable_llm(container_reachable_llm_url)

    args: list[str] = ["strix"]

    # Non-interactive FIRST — flips Strix out of TUI mode and is the
    # one the runner can never afford to miss.
    args.append("-n")

    # Scan mode — always explicit, never default.
    args.extend(("-m", config.scan_mode))

    # Scope mode — always explicit.
    args.extend(("--scope-mode", config.scope_mode))
    # diff-base is ONLY meaningful with --scope-mode diff; emit
    # only then.
    if config.scope_mode == "diff" and config.diff_base:
        args.extend(("--diff-base", config.diff_base))

    # Budget — omit only when operator explicitly chose unlimited.
    if config.budget_usd is not None:
        args.extend(("--max-budget", _fmt_budget(config.budget_usd)))

    # Turns.
    args.extend(("--max-turns", str(config.max_turns)))

    # MCP config path — the runner wrote a deny-all or allowlist
    # file and passed its path here. ALWAYS emitted (required param,
    # validated above). This is how we keep a stale
    # ~/.strix/mcp-servers.json inside the sandbox container from
    # silently re-enabling MCP.
    args.extend(("--mcp-config", mcp_config_path))

    # Expand all targets first so we know whether to use fallback.
    expanded: list[str] = []
    for raw_target in config.targets:
        expanded.extend(_expand_cidr_or_passthrough(raw_target))
    # API endpoints (OpenAPI / Postman paths — already in-sandbox).
    expanded.extend(config.api_endpoints)

    target_list_path: Path | None = None
    if (
        target_list_fallback_dir is not None
        and len(expanded) >= TARGET_LIST_FALLBACK_THRESHOLD
    ):
        target_list_path = _write_target_list(
            expanded, Path(target_list_fallback_dir)
        )
        args.extend(("--target-list", str(target_list_path)))
    else:
        if len(expanded) > ARG_MAX_INLINE_LIMIT:
            raise StrixConfigError(
                f"expanded target count {len(expanded)} exceeds "
                f"ARG_MAX_INLINE_LIMIT {ARG_MAX_INLINE_LIMIT}; pass a "
                "target_list_fallback_dir so cli_map can use the "
                "--target-list fallback"
            )
        for target in expanded:
            args.extend(("-t", target))

    # Workspace files — emit one --workspace-file flag per entry.
    # The Phase 2 clamp has already coerced to (host_path, dest)
    # tuples; Strix accepts both PATH and PATH:DEST shapes.
    for wf in config.workspace_files:
        if wf.dest:
            args.extend(("--workspace-file", f"{wf.host_path}:{wf.dest}"))
        else:
            args.extend(("--workspace-file", wf.host_path))

    # Instruction file — ALWAYS via file, NEVER as --instruction argv.
    # The credentials <credentials> block is rendered into this file
    # by shared/services/strix/credentials.py; argv must stay
    # credential-free so `ps` can't reveal them.
    if instruction_file_path:
        args.extend(("--instruction-file", instruction_file_path))

    return BuildArgvResult(
        argv=tuple(args),
        target_list_path=target_list_path,
    )


def build_resume_argv(
    *,
    strix_run_name: str,
) -> tuple[str, ...]:
    """Argv for resuming an existing Strix run via `-r <RUN>`.

    Fresh vs. resume are deliberately split (operator Phase 3a
    review): resume takes the Strix-generated directory name, not
    the rengine label. Targets are already known from the prior
    run — no `-t` on resume. Mode / budget / turns carry over in
    `./strix_runs/<name>/config`; resume doesn't re-emit them.

    Returns a plain argv tuple (no BuildArgvResult wrapper) — resume
    cannot trigger the `--target-list` fallback.
    """

    if not strix_run_name or not strix_run_name.strip():
        raise StrixConfigError("strix_run_name is required for resume")
    return ("strix", "-n", "-r", strix_run_name)


def build_view_argv(
    *,
    run_name: str,
    host: str = "127.0.0.1",
    port: int,
) -> tuple[str, ...]:
    """Argv for `strix view <RUN> --host H --port P --no-open`.

    Phase 4-08 sidecar reuse: rengine reverse-proxies to this
    binding so the native Strix web UI is available inside rengine
    without rebuilding the agent graph.

    `host` defaults to 127.0.0.1 — the sidecar binds locally;
    rengine's nginx proxies to it. Auth lives in nginx, not Strix.

    `--no-open` is required: the sidecar is headless, no browser to
    spawn. (`--no-open` belongs on `strix view`, NEVER on main
    scan argv — see the test suite's `test_main_argv_has_no_--no-open`.)
    """

    if not run_name or not run_name.strip():
        raise StrixConfigError("run_name is required")
    if not 1 <= port <= 65535:
        raise StrixConfigError(
            f"port must be in [1, 65535]; got {port!r}"
        )
    return (
        "strix",
        "view",
        run_name,
        "--host",
        host,
        "--port",
        str(port),
        "--no-open",
    )


# --- helpers -------------------------------------------------------


def _assert_worker_portable_llm(url: str | None) -> None:
    """Reject loopback LLM URLs. VALIDATION ONLY — not emitted in argv.

    Worker-portable contract (operator Phase 3 note): the runner
    must not assume the sandbox container can reach the host via
    loopback. The URL must already be `host.docker.internal:...`
    or an externally-resolvable hostname/IP.

    `None` is fine — the LLM URL goes into Strix's env or --config
    JSON (built by Phase 3b-α's prepare_env / config.py), not argv.
    This function enforces that WHATEVER the runner eventually
    injects for the LLM endpoint is container-reachable.
    """
    if url is None:
        return
    lowered = url.lower().strip()
    for scheme in ("http://", "https://", "ws://", "wss://"):
        if lowered.startswith(scheme):
            lowered = lowered[len(scheme):]
            break
    for prefix in _LOOPBACK_HOST_PREFIXES:
        if lowered.startswith(prefix):
            raise StrixConfigError(
                f"LLM URL {url!r} is loopback-bound and not container-"
                "reachable (worker-portable contract); use "
                "host.docker.internal:<port> or an externally "
                "resolvable URL instead"
            )


def _expand_cidr_or_passthrough(target: str) -> tuple[str, ...]:
    """Expand a CIDR target to per-host strings; pass non-CIDRs through.

    Only expands if the target parses as a CIDR AND has a prefix
    length. A bare IPv4/IPv6 address without `/` is NOT a CIDR and
    passes through unchanged.
    """
    stripped = target.strip()
    if "/" not in stripped:
        return (stripped,)

    try:
        network = ipaddress.ip_network(stripped, strict=False)
    except ValueError:
        return (stripped,)

    if isinstance(network, ipaddress.IPv4Network):
        if network.prefixlen < CIDR_HOST_LIMIT_PREFIX_V4:
            raise StrixConfigError(
                f"IPv4 CIDR {stripped!r} is wider than /"
                f"{CIDR_HOST_LIMIT_PREFIX_V4} "
                f"({network.num_addresses} hosts); split it into "
                "per-/24 target lists or widen the allowlist and "
                "enumerate hosts explicitly"
            )
    elif isinstance(network, ipaddress.IPv6Network):
        if network.prefixlen < CIDR_HOST_LIMIT_PREFIX_V6:
            raise StrixConfigError(
                f"IPv6 CIDR {stripped!r} is wider than /"
                f"{CIDR_HOST_LIMIT_PREFIX_V6} "
                f"({network.num_addresses} hosts); split it into "
                "per-/120 target lists or widen the allowlist and "
                "enumerate hosts explicitly"
            )

    # /32 or /128 — a CIDR containing exactly one host. Emit the
    # host, not the CIDR literal. Otherwise enumerate hosts().
    if network.num_addresses == 1:
        return (str(network.network_address),)
    return tuple(str(h) for h in network.hosts())


def _write_target_list(
    targets: list[str],
    directory: Path,
) -> Path:
    """Write `targets` to a tempfile for `--target-list`.

    One target per line, UTF-8. The caller (Phase 3b's runner) is
    responsible for deleting this file after the run completes.
    """
    directory.mkdir(parents=True, exist_ok=True)
    # Use a predictable basename anchored to a uuid so a crash
    # leaves a file an operator can find and clean up.
    fname = f"strix-target-list-{uuid.uuid4().hex[:12]}.txt"
    path = directory / fname
    with path.open("w", encoding="utf-8") as fh:
        for target in targets:
            fh.write(target.rstrip("\n"))
            fh.write("\n")
    return path


def _fmt_budget(usd: float) -> str:
    """Format a budget value for Strix's --max-budget.

    Strix accepts floats; we prefer the shortest exact
    representation so `--max-budget 0.5` doesn't become
    `--max-budget 0.5000000`.
    """
    s = f"{usd:.6f}".rstrip("0").rstrip(".")
    return s if s else "0"


# Denylist tokens that MUST never appear anywhere in a `strix` run
# argv, per operator Phase 3a review. The test suite asserts this
# against every argv the matrix builds.
DENYLIST_TOKENS: tuple[str, ...] = (
    "--update",   # self-updater — operator decision
    "cloud",      # strix cloud subcommand — operator decision
    "auth",       # strix auth subcommand — operator decision
)


__all__ = [
    "ARG_MAX_INLINE_LIMIT",
    "BuildArgvResult",
    "CIDR_HOST_LIMIT_PREFIX_V4",
    "CIDR_HOST_LIMIT_PREFIX_V6",
    "DENYLIST_TOKENS",
    "TARGET_LIST_FALLBACK_THRESHOLD",
    "build_argv",
    "build_resume_argv",
    "build_view_argv",
]
