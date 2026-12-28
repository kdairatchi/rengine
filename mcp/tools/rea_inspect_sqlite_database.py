# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-sqlite-database`.

Regenerate via `scripts/gen_capability_wrappers.py`.
"""

from __future__ import annotations

import asyncio
import shutil

from pydantic import Field

from mcp.capabilities import Capability
from mcp.context import ToolContext
from mcp.result import ToolResult
from mcp.tools.base import Tool, ToolGroup, ToolInput
from shared.definitions.features import Feature

_TOOL_BIN = "rea"
_CMD = "inspect-sqlite-database"


class Input(ToolInput):
    target: str = Field(
        description=(
            "The reNgine target (name or id) the call acts on. "
            "The call is scope-checked against the token before the tool runs."
        ),
    )
    extra_args: list[str] = Field(
        default_factory=list,
        description=(
            "Additional flags to pass to `rea inspect-sqlite-database`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_sqlite_database"
    title = "rea inspect-sqlite-database"
    description = "Inspect SQLite schema and optional ordinary-table rows from a local snapshot\n\n--- rea inspect-sqlite-database --help ---\nrea inspect-sqlite-database — Inspect SQLite schema and optional ordinary-table rows from a local snapshot\n\nUsage: rea inspect-sqlite-database <path> [options]\n\nArguments:\n  path  Local SQLite database snapshot\n\nOptions:\n  --table <string>                                    Exact ordinary table name to read\n  --column <array>                                    Repeat to select exact row columns in the requested order; requires table\n  --schema-scope <inventory|selected_table|database>  Compact inventory by default, or selected-table details when table is supplied; database requests full schema\n  --row-limit <value>                                 Positive safe integer row count; default 20; requires table\n  --row-offset <value>                                Non-negative safe integer rows to skip before the window; default 0; requires table\n  --worker-timeout-ms <value>                         Deadline in milliseconds for worker startup, queries and reply writing (default 30000), not snapshot acquisition or the whole call. Allow client headroom for acquisition, reply reads, cleanup and delivery. Fixed byte/heap limits do not change.\n  --producer-limits <value>                           JSON producer budget overrides. Keys and units follow this operation's producer_limits contract; changes apply on this call without restart and preserve tighter inherited OS limits.\n  --detail <complete|summary>                         Omit for complete Evidence when it fits the agent result budget (32768 compact JSON bytes by default, about 11k tokens) and its summary otherwise; complete always delivers everything; summary needs --evidence_output\n  --evidence_output <string>                          Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCus\n[truncated — see `{tool} {cmd} --help`]"
    capability = Capability.LAUNCH.value
    feature = Feature.TOOLBOX
    group = ToolGroup.INTERROGATE.value
    destructive = False
    examples = ()
    Input = Input

    async def run(self, ctx: ToolContext, args: Input) -> ToolResult:
        from mcp.tools._scope import resolve  # noqa: PLC0415

        scope = await resolve(ctx, args.target)
        bin_path = shutil.which(_TOOL_BIN)
        if not bin_path:
            return ToolResult(
                summary=f"{_TOOL_BIN} is not installed on the server.",
            )
        argv = [bin_path, _CMD, *args.extra_args]
        try:
            proc = await asyncio.wait_for(
                asyncio.create_subprocess_exec(
                    *argv,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                ),
                timeout=60,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=600)
            exit_code = proc.returncode
        except TimeoutError:
            return ToolResult(
                summary=f"{_TOOL_BIN} {_CMD} timed out.",
                caveats=("subprocess timeout — raise the timeout or narrow the call",),
            )

        return ToolResult(
            summary=f"{_TOOL_BIN} {_CMD} exited {exit_code}",
            data={
                "exit_code": exit_code,
                "stdout": stdout.decode(errors="replace"),
                "stderr": stderr.decode(errors="replace"),
                "target": scope.target.name if scope and scope.target else args.target,
            },
            caveats=() if exit_code == 0 else (f"non-zero exit {exit_code}",),
        )
