# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword sweep-run`.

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
_CMD = "sweep-run"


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
            "Additional flags to pass to `zword sweep-run`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_sweep_run"
    title = "zword sweep-run"
    description = 'Analyze and decompile discovered candidates: a bounded slice, or with --all every pending candidate in this one process\n\n--- zword sweep-run --help ---\nAnalyze and decompile discovered candidates: a bounded slice, or with --all every pending candidate in this one process\n\nUsage: zword sweep-run [OPTIONS] <BINARY_ID> <SWEEP_ID>\n\nArguments:\n  <BINARY_ID>  \n  <SWEEP_ID>   \n\nOptions:\n      --store <STORE>\n          [default: .zword]\n      --max-candidates <MAX_CANDIDATES>\n          [default: 8]\n      --all\n          Run until no candidate is pending or a bound below is reached. Progress is printed to stderr as JSON lines. An interrupted run is resumed by running the command again\n      --workers <WORKERS>\n          Worker threads for --all, from 1 to 64. Defaults to one less than the available cores\n      --time-budget <TIME_BUDGET>\n          With --all: stop claiming candidates after this many seconds\n      --candidate-deadline-ms <CANDIDATE_DEADLINE_MS>\n          With --all: record a candidate as failed after this many milliseconds. Defaults to 120000\n  -h, --help\n          Print help'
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
