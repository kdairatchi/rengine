# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea search-instructions`.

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
_CMD = "search-instructions"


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
            "Additional flags to pass to `rea search-instructions`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_search_instructions"
    title = "rea search-instructions"
    description = "Find analyzed instructions by mnemonic, operand text or immediate value; only disassembled instructions are searched\n\n--- rea search-instructions --help ---\nrea search-instructions — Find analyzed instructions by mnemonic, operand text or immediate value; only disassembled instructions are searched\n\nUsage: rea search-instructions <path> [options]\n\nArguments:\n  path  Local executable path\n\nOptions:\n  --mnemonic <string>                                                                         Instruction mnemonic; literal compares it whole\n  --operand <string>                                                                          Text inside one operand\n  --mode <literal|regex>                                                                      Match mnemonic and operand as literal text or a regex (default: literal)\n  --case-sensitive                                                                            Match mnemonic and operand case\n  --scalar <string>                                                                           Immediate value, decimal or 0x hexadecimal\n  --scalar-mask <string>                                                                      0x hexadecimal mask applied before comparing scalar\n  --procedure <string>                                                                        Search only this procedure's body; excludes bounds\n  --start <string>                                                                            Inclusive start address\n  --end <string>                                                                              Inclusive end address\n  --limit <value>                                                                             Maximum matches on this page (default: 100)\n  --cursor <string>                                                                           Continuation from the same query's next_cursor\n  --target-format <dos-com|raw-binary|gamecube-dol>           \n[truncated — see `{tool} {cmd} --help`]"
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
