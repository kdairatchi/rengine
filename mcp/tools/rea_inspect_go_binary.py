# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-go-binary`.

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
_CMD = "inspect-go-binary"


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
            "Additional flags to pass to `rea inspect-go-binary`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_go_binary"
    title = "rea inspect-go-binary"
    description = 'Inspect embedded Go compiler, modules, build settings and optional static (ptr, len) string literals without target execution\n\n--- rea inspect-go-binary --help ---\nrea inspect-go-binary — Inspect embedded Go compiler, modules, build settings and optional static (ptr, len) string literals without target execution\n\nUsage: rea inspect-go-binary <path> [options]\n\nArguments:\n  path  Local ELF, PE, thin Mach-O or universal Mach-O image\n\nOptions:\n  --architecture <x86|x86_64|arm|arm64|arm64e|arm64e.x1>  Slice to read from a universal Mach-O, by CPU family; arm64e and arm64e.x1 read only a slice of that subtype, the same match lipo uses when it thins a file; when several slices share a family, arm64 (arm64 or arm64v8) or x86_64 names the subtype, and a value matching several slices is refused; required for universal files\n  --include-string-literals                               Also recover bounded inferred Go UTF-8 string literals from static (ptr, len) headers\n  --max-input-bytes <value>                               Stable input byte admission; does not raise report or parser budgets. Default 2147483648. Positive safe integer, maximum 9007199254740991; byte maxima reflect runtime Buffer/string representability including base64 expansion. Applies on the next inspection without restart.\n  --max-report-bytes <value>                              Complete normalized Go report byte admission; independent of MCP response delivery. Default 8388608. Positive safe integer, maximum 536870888; byte maxima reflect runtime Buffer/string representability including base64 expansion. Applies on the next inspection without restart.\n  --max-build-info-bytes <value>                          Aggregate embedded Go build-info string bytes, including compiler version and framed module text. Default 1048576. Positive safe integer, maximum 402653166; byte maxima reflect runtime Buffer/string representability including base64 expansion. Applies on the next insp\n[truncated — see `{tool} {cmd} --help`]'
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
