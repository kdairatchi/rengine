# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-macho-function-starts`.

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
_CMD = "inspect-macho-function-starts"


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
            "Additional flags to pass to `rea inspect-macho-function-starts`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_macho_function_starts"
    title = "rea inspect-macho-function-starts"
    description = 'List Mach-O function starts and data-in-code entries without executing the image\n\n--- rea inspect-macho-function-starts --help ---\nrea inspect-macho-function-starts — List Mach-O function starts and data-in-code entries without executing the image\n\nUsage: rea inspect-macho-function-starts <path> [options]\n\nArguments:\n  path  Local thin Mach-O or universal Mach-O image\n\nOptions:\n  --architecture <x86|x86_64|arm|arm64|arm64e|arm64e.x1>  Slice to read from a universal Mach-O, by CPU family; arm64e and arm64e.x1 read only a slice of that subtype, the same match lipo uses when it thins a file; when several slices share a family, arm64 (arm64 or arm64v8) or x86_64 names the subtype, and a value matching several slices is refused; required for universal files\n  --max-file-bytes <value>                                Maximum bytes this reader reads from the artifact: headers, load commands and the LINKEDIT ranges they reference (default 64 MiB). The file may be larger; its one hashing pass is not counted (default: 67108864)\n  --max-structure-bytes <value>                           Maximum bytes of one native header, section or load-command table this reader decodes, and of the section names decoded from it (default 16 MiB)\n  --max-entries <value>                                   Maximum function starts plus data-in-code entries to decode (default 2097152); a larger pair of tables fails without partial success (default: 2097152)\n  --kind <all|starts|data>                                Return both tables, only function starts, or only data-in-code entries; counts always cover every entry (default: all)\n  --offset <value>                                        Zero-based index into each selected table (default: 0)\n  --limit <value>                                         Maximum entries to return from each selected table; 0 returns counts only (default: 64)\n\nCustom Global Options:\n  --timings  Write measure\n[truncated — see `{tool} {cmd} --help`]'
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
