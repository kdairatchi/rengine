# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-native-dispatch-metadata`.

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
_CMD = "inspect-native-dispatch-metadata"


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
            "Additional flags to pass to `rea inspect-native-dispatch-metadata`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_native_dispatch_metadata"
    title = "rea inspect-native-dispatch-metadata"
    description = 'Inspect typed Objective-C and Swift dispatch metadata\n\n--- rea inspect-native-dispatch-metadata --help ---\nrea inspect-native-dispatch-metadata — Inspect typed Objective-C and Swift dispatch metadata\n\nUsage: rea inspect-native-dispatch-metadata <path> [options]\n\nArguments:\n  path  Target path used to bind the result evidence\n\nOptions:\n  --max-records <value>                                                                       Maximum symbol records to inspect (default: 5000)\n  --objc-class-import-address <array>                                                         Exact pointer-slot address from the selected name inventory, used to report decoded Objective-C class import bindings (repeatable)\n  --objc-class-import-addresses-complete                                                      The addresses include every selected class-label row; otherwise binding coverage stays partial when the record budget truncates the scan\n  --max-input-bytes <value>                                                                   Largest target file REA reads into memory for binary metadata, in bytes. Omitted: 67108864 (64 MiB). The whole file counts, including every slice of a universal Mach-O. At most 1073741824 (1 GiB).\n  --snapshot <string>                                                                         Load or update the local analysis snapshot\n  --target-format <dos-com|raw-binary|gamecube-dol>                                           Explicit interpretation: dos-com or raw-binary (headerless), or gamecube-dol (GameCube/Wii DOL, never auto-detected); omission preserves header-based detection\n  --architecture <6502|8051|x86|x86_64|arm|arm64|m68k>                                        Caller-supplied CPU family; required with --target-format raw-binary, must be omitted with gamecube-dol\n  --entry-point <string>                                                                  \n[truncated — see `{tool} {cmd} --help`]'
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
