# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword functions`.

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
_CMD = "functions"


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
            "Additional flags to pass to `zword functions`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_functions"
    title = "zword functions"
    description = 'Find sweep functions by name, start address, containing address, or status\n\n--- zword functions --help ---\nFind sweep functions by name, start address, containing address, or status\n\nUsage: zword functions [OPTIONS] <BINARY_ID>\n\nArguments:\n  <BINARY_ID>  \n\nOptions:\n      --sweep-id <SWEEP_ID>            Sweep to search. Defaults to the sweep with the most results\n      --name <NAME>                    Exact function name\n      --name-contains <NAME_CONTAINS>  Substring of the function name\n      --ignore-case                    \n      --address <ADDRESS>              Exact start address in hexadecimal\n      --containing <CONTAINING>        Hexadecimal address anywhere inside a saved function body\n      --status <STATUS>                One of complete, partial, unsupported, failed, or pending\n      --offset <OFFSET>                [default: 0]\n      --limit <LIMIT>                  [default: 32]\n      --probe-limit <PROBE_LIMIT>      Saved graphs a --containing search may load, from 1 to 128 [default: 32]\n      --store <STORE>                  [default: .zword]\n  -h, --help                           Print help'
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
