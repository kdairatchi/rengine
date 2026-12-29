"""[sidecar-ok: Phase 3b-α prepare_mcp_config helper for the Strix run provider. Pairs with cli_map's `--mcp-config <path>` emission (always-on, so a stale ~/.strix/mcp-servers.json inside the sandbox container can't silently re-enable MCP). No stock MCP config writer — rengine's MCP catalog is read-only; this is the WRITE side, per-run.]

Write a per-run MCP config file for Strix.

Shape Strix reads (observed from v1.7.1 `--help` + MCP spec):

    {
      "mcpServers": {
        "<name>": {
          "command": "<cmd>",
          "args": ["..."],
          "env": {"VAR": "value"}
        }
      }
    }

Operator contract (Phase 3a.1):

- The runner ALWAYS writes an MCP config file and passes
  `--mcp-config <path>` via cli_map.build_argv. There is no
  "MCP not configured" path — an empty allowlist writes
  `{"mcpServers": {}}` which denies every MCP server.
- The file is written to a rengine-controlled temp dir (NOT
  `/tmp` implicitly) and chmod'd `0600` (owner-read/write only).
  An MCP server entry can carry a token (e.g. GitHub PAT); a
  world-readable `/tmp/mcp.json` defeats the hardening.
- Phase 3b-β's runner is responsible for unlinking the file after
  the run via `cleanup_run_artifacts()`.

Resolution layer (DELIBERATELY NOT HERE):

This module does NOT read the rengine MCP server catalog; it
takes a `servers: dict[str, dict]` input. The runner resolves
`config.mcp_allowlist` (tuple of server names) against the
catalog and hands the resolved {name: server_dict} map in.
Keeping the catalog lookup out of this module means it stays
testable without a DB.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path


def prepare_mcp_config(
    servers: dict[str, dict],
    *,
    scratch_dir: str | os.PathLike[str],
) -> Path:
    """Write the MCP config file and return its path.

    `servers` is `{name: {command, args, env}}` — already resolved
    by the runner from `config.mcp_allowlist` against the rengine
    MCP catalog. Pass `{}` for deny-all (empty allowlist case).

    `scratch_dir` must be a rengine-controlled temp dir — Phase
    3b-β's runner creates one under the StrixRun scratch root.

    Returns the Path. The file is written with 0600 perms owner-
    only so an MCP server entry's credentials are not visible to
    other users on the host.
    """

    scratch = Path(scratch_dir)
    scratch.mkdir(parents=True, exist_ok=True)

    payload = {"mcpServers": _clean(servers)}

    fname = f"strix-mcp-{uuid.uuid4().hex[:12]}.json"
    path = scratch / fname
    # Write with 0600 from the first byte — don't write unrestricted
    # then chmod, since a reader could open the file between the
    # write and the chmod. os.open with O_CREAT|O_WRONLY|O_EXCL +
    # mode 0o600 gives the right atomicity.
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        mode=0o600,
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(
                payload,
                fh,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
            )
    except Exception:
        # If writing fails, unlink the file we just created so a
        # retry doesn't trip O_EXCL.
        path.unlink(missing_ok=True)
        raise

    return path


def _clean(servers: dict[str, dict]) -> dict[str, dict]:
    """Strict-pass a server map: only emit known keys.

    Rengine's MCP catalog may carry rengine-side metadata (slug,
    description, catalog id). Strix only understands
    `command` / `args` / `env`; anything else in the server
    dict is silently dropped so a future catalog schema change
    can't accidentally leak rengine-internal state into the MCP
    config Strix sees.
    """
    out: dict[str, dict] = {}
    for name, body in servers.items():
        if not isinstance(body, dict):
            continue
        entry: dict[str, object] = {}
        if "command" in body:
            entry["command"] = str(body["command"])
        if "args" in body:
            args = body["args"]
            if isinstance(args, (list, tuple)):
                entry["args"] = [str(a) for a in args]
        if "env" in body:
            env = body["env"]
            if isinstance(env, dict):
                entry["env"] = {
                    str(k): str(v) for k, v in env.items()
                }
        out[str(name)] = entry
    return out


__all__ = ["prepare_mcp_config"]
