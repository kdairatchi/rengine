# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-firmware-vector-table`.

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
_CMD = "inspect-firmware-vector-table"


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
            "Additional flags to pass to `rea inspect-firmware-vector-table`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_firmware_vector_table"
    title = "rea inspect-firmware-vector-table"
    description = 'Decode an ARM M-profile, ARM A/R, RISC-V mtvec, AVR, or M68000 interrupt/exception vector table without executing it\n\n--- rea inspect-firmware-vector-table --help ---\nrea inspect-firmware-vector-table — Decode an ARM M-profile, ARM A/R, RISC-V mtvec, AVR, or M68000 interrupt/exception vector table without executing it\n\nUsage: rea inspect-firmware-vector-table <path> [options]\n\nArguments:\n  path  Local firmware binary or flash dump\n\nOptions:\n  --architecture <armv6-m|armv7-m|armv7e-m|armv8-m.base|armv8-m.main|armv8.1-m.main|arm-a-r|riscv|avr|m68k>  Target profile: an ARM M-profile variant (armv6-m..armv8.1-m.main), arm-a-r, riscv, avr, or m68k\n  --base-address <string>                                                                                    32-bit load base address for file offset 0\n  --vector-table-offset <value>                                                                              Byte offset of the vector table (4-byte aligned for 32-bit profiles, 2-byte aligned for avr) (default: 0)\n  --avr-slot-bytes <value>                                                                                   Explicit AVR vector slot width in bytes (2 or 4) when observed bytes do not disambiguate stride\n  --max-entries <value>                                                                                      Maximum vector or trap slots to decode (default: 256)\n  --svd-xml <string>                                                                                         Optional CMSIS-SVD XML text for external IRQ names\n  --max-svd-xml-nodes <value>                                                                                Maximum XML nodes admitted when parsing svd_xml (default: 200000)\n  --max-svd-expanded-chars <value>                                                                           Maximum cumulative CMSIS-SVD interrupt metadata characters (default: 1048576)\n  --max-file-bytes <value>                                 \n[truncated — see `{tool} {cmd} --help`]'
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
