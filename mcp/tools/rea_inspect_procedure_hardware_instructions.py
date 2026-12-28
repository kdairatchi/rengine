# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-procedure-hardware-instructions`.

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
_CMD = "inspect-procedure-hardware-instructions"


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
            "Additional flags to pass to `rea inspect-procedure-hardware-instructions`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_procedure_hardware_instructions"
    title = "rea inspect-procedure-hardware-instructions"
    description = 'Extract non-MMIO hardware instructions (system registers, CSRs, port I/O, barriers) from one procedure. Supply at least one of the positional address or --procedure. Equal values are accepted; conflicts fail.\n\n--- rea inspect-procedure-hardware-instructions --help ---\nrea inspect-procedure-hardware-instructions — Extract non-MMIO hardware instructions (system registers, CSRs, port I/O, barriers) from one procedure. Supply at least one of the positional address or --procedure. Equal values are accepted; conflicts fail.\n\nUsage: rea inspect-procedure-hardware-instructions <path> [address] [options]\n\nArguments:\n  path     Local executable or firmware path\n  address  Procedure name or address. Supply at least one of the positional address or --procedure.\n\nOptions:\n  --hardware-architecture <arm|arm64|riscv|xtensa|mips|x86|x86_64>                            Explicit ISA family (arm, arm64, riscv, xtensa, mips, x86, or x86_64)\n  --snapshot <string>                                                                         Load and update a local analysis snapshot\n  --target-format <dos-com|raw-binary|gamecube-dol>                                           Explicit interpretation: dos-com or raw-binary (headerless), or gamecube-dol (GameCube/Wii DOL, never auto-detected); omission preserves header-based detection\n  --architecture <6502|8051|x86|x86_64|arm|arm64|m68k>                                        Caller-supplied CPU family; required with --target-format raw-binary, must be omitted with gamecube-dol\n  --entry-point <string>                                                                      Caller-supplied code entry address (0xhex), also the load address without --base-address; required with --target-format raw-binary unless --architecture-variant is given, optional with gamecube-dol (must equal the DOL header entry)\n  --base-address <string>                                                                     Address of raw file offset 0 (0xhex), separate from --entry-point; only with --architecture-variant\n  --architecture-variant <a\n[truncated — see `{tool} {cmd} --help`]'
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
