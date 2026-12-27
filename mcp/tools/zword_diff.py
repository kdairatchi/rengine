# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword diff`.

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

_TOOL_BIN = "zword"
_CMD = "diff"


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
            "Additional flags to pass to `zword diff`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_diff"
    title = "zword diff"
    description = 'Compare two builds of one binary: matched, changed, added and removed functions, and what differs inside a matched pair. One call from two paths or binary IDs; repeat the same call while it answers preparing\n\n--- zword diff --help ---\nCompare two builds of one binary: matched, changed, added and removed functions, and what differs inside a matched pair. One call from two paths or binary IDs; repeat the same call while it answers preparing\n\nUsage: zword diff [OPTIONS] <OLD> <NEW>\n\nArguments:\n  <OLD>  The old build: a 64-digit binary ID or a path\n  <NEW>  The new build: a 64-digit binary ID or a path\n\nOptions:\n      --view <VIEW>\n          summary (counts and the most changed pairs), changed, identical, added, removed, unmatched (ambiguous groups), or pair (with --function) [default: summary]\n      --function <FUNCTION>\n          For --view pair: a function name, or an address with 0x, of the build --side names\n      --side <SIDE>\n          old (default; new for --view added): the build --function, --from and --to refer to [possible values: old, new]\n      --name-contains <NAME_CONTAINS>\n          Keep rows whose name on either side contains this text, ignoring case\n      --from <FROM>\n          Keep rows whose address on --side is at or above this (0x...)\n      --to <TO>\n          Keep rows whose address on --side is below this (0x...)\n      --offset <OFFSET>\n          [default: 0]\n      --limit <LIMIT>\n          Rows per page, 1 to 256 (default 32; pseudocode lines for pair, default 64)\n      --no-names\n          Match without symbol or export names, as for stripped builds\n      --detail <DETAIL>\n          brief (default): the answer, status, which sources are partial, what is inferred, and the binary_id of a call made by path. full: adds the index summaries and IDs, artifact pins, coverage, extents, evidence, every call or string site, and the explanatory notes. A brief answer is the full answer with keys left out [default: brief] [possible values: brief, full]\n      --budget-ms <BUDGET_MS>\n        \n[truncated — see `{tool} {cmd} --help`]'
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
