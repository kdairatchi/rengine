# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-firmware-mmio`.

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
_CMD = "inspect-firmware-mmio"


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
            "Additional flags to pass to `rea inspect-firmware-mmio`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_firmware_mmio"
    title = "rea inspect-firmware-mmio"
    description = 'Find MMIO peripheral addresses accessed by ARM, Xtensa, RISC-V, MIPS32, PowerPC, or ARM64 firmware without executing code\n\n--- rea inspect-firmware-mmio --help ---\nrea inspect-firmware-mmio — Find MMIO peripheral addresses accessed by ARM, Xtensa, RISC-V, MIPS32, PowerPC, or ARM64 firmware without executing code\n\nUsage: rea inspect-firmware-mmio <path> [options]\n\nArguments:\n  path  Local firmware binary or flash image\n\nOptions:\n  --architecture <arm-thumb|arm-a32|xtensa|riscv32|riscv64|mips32le|mips32be|ppc32be|arm64>  Instruction set: arm-thumb, arm-a32, xtensa, riscv32, riscv64, mips32le, mips32be, ppc32be, or arm64\n  --base-address <string>                                                                    Hex load base address for file offset 0\n  --scan-offset <value>                                                                      Instruction-aligned byte offset where scanning begins (default: 0)\n  --max-scan-bytes <value>                                                                   Maximum instruction stream bytes to scan (default: 16777216)\n  --max-window-instructions <value>                                                          Split-immediate tracking window after a high-immediate producer (default: 16)\n  --mmio-only                                                                                Drop RAM, flash, and unclassified addresses unless matched by svd_xml (default: true)\n  --svd-xml <string>                                                                         Optional CMSIS-SVD XML text for peripheral and register names\n  --max-svd-xml-nodes <value>                                                                Maximum XML nodes admitted when parsing svd_xml (default: 200000)\n  --max-svd-expanded-chars <value>                                                           Maximum CMSIS-SVD peripheral/register characters (split-immediate) (default: 1048576)\n  --max-representation-bytes <value>            \n[truncated — see `{tool} {cmd} --help`]'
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
