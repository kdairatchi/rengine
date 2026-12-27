# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea address-to-file-offset`.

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
_CMD = "address-to-file-offset"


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
            "Additional flags to pass to `rea address-to-file-offset`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_address_to_file_offset"
    title = "rea address-to-file-offset"
    description = 'Map one analysis address to a file offset; memory bytes may differ and ranges may not be contiguous\n\n--- rea address-to-file-offset --help ---\nrea address-to-file-offset — Map one analysis address to a file offset; memory bytes may differ and ranges may not be contiguous\n\nUsage: rea address-to-file-offset <path> <address> [options]\n\nArguments:\n  path     Local executable path\n  address  Exact provider memory address\n\nOptions:\n  --target-format <dos-com|raw-binary|gamecube-dol>                                           Explicit interpretation: dos-com or raw-binary (headerless), or gamecube-dol (GameCube/Wii DOL, never auto-detected); omission preserves header-based detection\n  --architecture <6502|8051|x86|x86_64|arm|arm64|m68k>                                        Caller-supplied CPU family; required with --target-format raw-binary, must be omitted with gamecube-dol\n  --entry-point <string>                                                                      Caller-supplied code entry address (0xhex), also the load address without --base-address; required with --target-format raw-binary unless --architecture-variant is given, optional with gamecube-dol (must equal the DOL header entry)\n  --base-address <string>                                                                     Address of raw file offset 0 (0xhex), separate from --entry-point; only with --architecture-variant\n  --architecture-variant <armv6-m|armv7-m|armv7e-m|armv8-m.base|armv8-m.main|armv8.1-m.main>  ARM M-profile variant of a raw image, decoded in Thumb state; requires --architecture arm and --base-address\n  --vector-table-address <string>                                                             Address of the M-profile vector table (0xhex) when --entry-point is omitted and the table is not at --base-address\n  --provider <value>                                                                          Bind deep analysis to a provider ID\n[truncated — see `{tool} {cmd} --help`]'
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
