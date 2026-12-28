# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea trace-native-values`.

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
_CMD = "trace-native-values"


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
            "Additional flags to pass to `rea trace-native-values`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_trace_native_values"
    title = "rea trace-native-values"
    description = 'Trace bounded native def-use and call dependencies\n\n--- rea trace-native-values --help ---\nrea trace-native-values — Trace bounded native def-use and call dependencies\n\nUsage: rea trace-native-values <path> <procedure> [options]\n\nArguments:\n  path       Local native executable or app path\n  procedure  Explicit native procedure symbol or address\n\nOptions:\n  --max-depth <value>                                                                         Maximum call traversal depth (default: 3)\n  --max-functions <value>                                                                     Maximum function decompilations (default: 16)\n  --max-call-sites <value>                                                                    Maximum static call-site resolutions (default: 256)\n  --max-nodes <value>                                                                         Maximum retained graph nodes (default: 5000)\n  --max-edges <value>                                                                         Maximum retained graph edges (default: 10000)\n  --offset <value>                                                                            First graph node index (default: 0)\n  --limit <value>                                                                             Maximum nodes on this page (default: 1000)\n  --target-format <dos-com|raw-binary|gamecube-dol>                                           Explicit interpretation: dos-com or raw-binary (headerless), or gamecube-dol (GameCube/Wii DOL, never auto-detected); omission preserves header-based detection\n  --architecture <6502|8051|x86|x86_64|arm|arm64|m68k>                                        Caller-supplied CPU family; required with --target-format raw-binary, must be omitted with gamecube-dol\n  --entry-point <string>                                                                      Caller-supplied code\n[truncated — see `{tool} {cmd} --help`]'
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
