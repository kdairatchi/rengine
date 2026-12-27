# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea execute-rizin-command`.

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
_CMD = "execute-rizin-command"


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
            "Additional flags to pass to `rea execute-rizin-command`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_execute_rizin_command"
    title = "rea execute-rizin-command"
    description = "Execute one Rizin command against a local artifact\n\n--- rea execute-rizin-command --help ---\nrea execute-rizin-command — Execute one Rizin command against a local artifact\n\nUsage: rea execute-rizin-command <path> <command> [options]\n\nArguments:\n  path     Path to the local artifact to analyze.\n  command  One caller-selected Rizin command.\n\nOptions:\n  --asm-arch <string>           Rizin arch plugin, passed as -a, such as arm. Plugins differ between builds; e asm.arch=? lists them.\n  --asm-bits <value>            Rizin asm.bits, passed as -b: 4, 8, 16, 32 or 64, such as 16 for Thumb. Omitted, Rizin's default applies.\n  --asm-cpu <string>            Rizin asm.cpu, passed as -e asm.cpu=, such as cortexm; e asm.cpu=? lists those of the selected arch.\n  --base-address <string>       Address of file offset 0. REA passes -n and -m, so Rizin maps the file there as a raw image, reads no format headers, and keeps its default decoder unless asm_arch and asm_bits select one.\n  --command-timeout-ms <value>  Wall-clock budget in milliseconds. Target preflight shares one budget across stat and digest, and the one-shot command receives that budget again (default 120000 each). Omitted means 120000. Applies on the next call. Output admission is separately controlled by max_output_bytes; does not raise Ghidra or Hopper startup deadlines or debugger session deadlines.\n  --max-output-bytes <value>    Combined stdout/stderr byte budget before decoding (default 16777216, range 1..44651859). Applies on the next call without restarting REA. The maximum reserves JSON-escaping space for both Evidence mirrors under Node's single-string ceiling. Reaching it stops collection and requests provider termination; completion remains unknown. Confirm effects and cleanup before repeating a command. Does not raise the MCP client's receive buffer.\n\nCustom Global Options:\n  --timings  Write measured c\n[truncated — see `{tool} {cmd} --help`]"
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
