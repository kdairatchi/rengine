"""[sidecar-ok: Phase 3a pure config→argv mapper for the Strix run-type provider. Extends the strix service module Phase 1 opened; not a parallel registry. The argv builder sits beside scope.py (which gates targets BEFORE argv is built) and config.py (which produces the Strix --config JSON for LiteLLM — a separate concern). No stock arg-builder covers the clamped-request → CLI-args transform for a run-type provider.]

Strix CLI mapper — pure function `build_argv(config, *, run_name, container_reachable_llm_url)` → argv tuple.

Contract:

- Always emits `-n` (non-interactive) — never leaves Strix in TUI mode.
- Always emits explicit `-m <mode>` — never relies on Strix's own default.
- Always emits `--max-budget` when the operator set one (omitted only
  for explicit unlimited runs, which the caller must opt into by
  passing `budget_usd=None`; omission is already how Strix interprets
  unlimited).
- Always emits `--max-turns <N>` — the Phase 2 clamp already picked
  a safe default by scan_mode.
- CIDR expansion: a CIDR entry in the ALLOWLIST is fine; a CIDR as a
  TARGET is rejected by scope.py. But the operator may have resolved
  a CIDR to a per-host target list upstream — this function accepts
  CIDR strings in `targets` AND expands them to per-host `-t` args
  here, so the runner has one place that owns target expansion.
  - /24 or smaller: fine (up to 256 hosts).
  - /23 or larger (more hosts than /24): `StrixConfigError(exit=2)`.
  - IPv6 CIDR: same /112 cap (65k hosts; /111 rejected).

Worker-portable contract (per operator Phase 3 note):

- Never emits `127.0.0.1` or `localhost` in argv. The container
  reachable LLM URL is passed in explicitly; the runner takes it
  from `local_discovery` (host.docker.internal:*) or from env
  `LLM_API_BASE`, and if the runner tries to pass a loopback URL
  this function raises.
- Never reads the host filesystem. Instruction file + workspace file
  paths are opaque strings that Phase 3b's runner will have already
  copied into the mounted scratch dir. This function only emits them.

Phase 3a tests cover:

- argv shape across all scan_mode / scope_mode combinations.
- CIDR expansion counts and /23 reject.
- loopback LLM URL reject.
- credential block present as --instruction-file arg, NEVER in argv.
- --no-open belongs on `strix view`, not main — this function is for
  main; view argv is a separate helper.
"""

from __future__ import annotations

import ipaddress
from typing import TYPE_CHECKING

from shared.services.strix.run_config import StrixConfigError

if TYPE_CHECKING:  # pragma: no cover
    from shared.services.strix.run_config import StrixRunConfig

# IPv4 /24 is 256 hosts. Any wider network (prefix length < 24) is
# refused. Operators needing a /23 run scope must pass the scope as
# an allowlist entry and enumerate the two /24s as separate target
# lists — explicit > implicit.
CIDR_HOST_LIMIT_PREFIX_V4 = 24
# IPv6 mirror: /112 is 65k hosts. Wider networks are refused.
CIDR_HOST_LIMIT_PREFIX_V6 = 112

# Loopbacks + unspecifieds + link-local are rejected in the LLM URL
# because the sandbox container can't reach them from inside its own
# netns. Expanded in the worker-portable contract test.
_LOOPBACK_HOST_PREFIXES: tuple[str, ...] = (
    "localhost",
    "127.",
    "::1",
    "[::1]",
    "0.0.0.0",
)


def build_argv(
    config: "StrixRunConfig",
    *,
    run_name: str,
    instruction_file_path: str | None = None,
    container_reachable_llm_url: str | None = None,
) -> tuple[str, ...]:
    """Produce the argv tuple for `strix` from a validated config.

    Pure: no I/O, no DB, no filesystem reads. The runner is
    responsible for having copied instruction / workspace files into
    the mounted scratch dir and passing their IN-SANDBOX paths here.

    Raises `StrixConfigError(exit_code=2)` on:
      - CIDR target wider than /24 (IPv4) or /112 (IPv6).
      - Loopback LLM URL passed in (worker-portable contract).
      - Empty run_name.
    """

    if not run_name or not run_name.strip():
        raise StrixConfigError("run_name is required")

    _assert_worker_portable_llm(container_reachable_llm_url)

    args: list[str] = ["strix"]

    # Non-interactive FIRST — this flag flips Strix out of TUI mode
    # and is the one the runner can never afford to miss.
    args.append("-n")

    # Scan mode — always explicit, never default.
    args.extend(("-m", config.scan_mode))

    # Scope mode — always explicit.
    args.extend(("--scope-mode", config.scope_mode))
    if config.diff_base:
        args.extend(("--diff-base", config.diff_base))

    # Budget — omit only when operator explicitly chose unlimited.
    if config.budget_usd is not None:
        args.extend(("--max-budget", _fmt_budget(config.budget_usd)))

    # Turns.
    args.extend(("--max-turns", str(config.max_turns)))

    # Severity floor is a POST-filter — rengine side. Not emitted to
    # strix argv (Strix's --fail-on sets exit-code behavior, not
    # severity filtering of findings).

    # Targets — with CIDR expansion.
    for raw_target in config.targets:
        for expanded in _expand_cidr_or_passthrough(raw_target):
            args.extend(("-t", expanded))

    # API endpoints (OpenAPI / Postman paths — already in-sandbox).
    for endpoint in config.api_endpoints:
        args.extend(("-t", endpoint))

    # MCP allowlist — emitted as repeated --mcp-server flags. Phase 2
    # kept this opt-in; empty tuple means MCP disabled, which Strix
    # interprets as "no MCP servers wired" by not passing the flag.
    for server in config.mcp_allowlist:
        args.extend(("--mcp-server", server))

    # Workspace files — same assumption as instruction file: the
    # runner copied them into the mount, these are in-sandbox paths.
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

    # Resume — only when explicitly requested.
    if config.resume_run:
        args.extend(("-r", config.resume_run))

    return tuple(args)


def build_view_argv(
    *,
    run_name: str,
    host: str = "127.0.0.1",
    port: int,
) -> tuple[str, ...]:
    """Argv for `strix view <RUN> --host H --port P --no-open`.

    Phase 4-08 sidecar reuse: rengine reverse-proxies to this binding
    so the native Strix web UI is available inside rengine without
    rebuilding the agent graph.

    `host` defaults to 127.0.0.1 because the SIDECAR binds locally;
    rengine's nginx proxies to it. The sidecar is the only port-bound
    surface — the proxy auth happens in nginx, not Strix.

    `--no-open` is required: the sidecar is headless, there's no
    browser to spawn.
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
    """Reject loopback LLM URLs passed into argv building.

    Worker-portable contract (operator Phase 3 note): the runner
    must not assume the sandbox container can reach the host via
    loopback. The URL must already be `host.docker.internal:...`
    or an externally-resolvable hostname/IP. `None` is fine — the
    LLM URL goes into the Strix --config JSON (built by config.py),
    not argv; this is the contract that whatever argv DOES carry
    about the LLM endpoint must be container-reachable.
    """
    if url is None:
        return
    lowered = url.lower().strip()
    # Strip scheme for prefix check — http://127.0.0.1 and 127.0.0.1
    # both count.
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

    # CIDR detection: must parse AND have a numeric suffix. Strings
    # like "example.com/path" fail here cleanly.
    try:
        network = ipaddress.ip_network(stripped, strict=False)
    except ValueError:
        return (stripped,)

    # Respect the per-family prefix limit.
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
                "per-/112 target lists or widen the allowlist and "
                "enumerate hosts explicitly"
            )

    # /32 or /128 — a CIDR containing exactly one host. Emit the
    # host, not the CIDR literal. Otherwise enumerate hosts().
    if network.num_addresses == 1:
        return (str(network.network_address),)
    return tuple(str(h) for h in network.hosts())


def _fmt_budget(usd: float) -> str:
    """Format a budget value for Strix's --max-budget.

    Strix accepts floats; we prefer the shortest exact representation
    so `--max-budget 0.5` doesn't become `--max-budget 0.5000000`.
    """
    # Trim trailing zeros but keep at least the decimal point when
    # the value is not an integer.
    s = f"{usd:.6f}".rstrip("0").rstrip(".")
    return s if s else "0"


__all__ = [
    "build_argv",
    "build_view_argv",
    "CIDR_HOST_LIMIT_PREFIX_V4",
    "CIDR_HOST_LIMIT_PREFIX_V6",
]
