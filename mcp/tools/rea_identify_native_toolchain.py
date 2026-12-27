# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea identify-native-toolchain`.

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
_CMD = "identify-native-toolchain"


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
            "Additional flags to pass to `rea identify-native-toolchain`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_identify_native_toolchain"
    title = "rea identify-native-toolchain"
    description = 'Identify a Nim, Zig, GHC, OCaml, D or Fortran toolchain from markers in the image\n\n--- rea identify-native-toolchain --help ---\nrea identify-native-toolchain — Identify a Nim, Zig, GHC, OCaml, D or Fortran toolchain from markers in the image\n\nUsage: rea identify-native-toolchain <path> [options]\n\nArguments:\n  path  Local ELF, Mach-O, or PE image\n\nOptions:\n  --architecture <x86|x86_64|arm|arm64|arm64e|arm64e.x1>  Slice to read from a universal Mach-O, by CPU family; arm64e and arm64e.x1 read only a slice of that subtype, the same match lipo uses when it thins a file; when several slices share a family, arm64 (arm64 or arm64v8) or x86_64 names the subtype, and a value matching several slices is refused; required for universal files\n  --max-structure-bytes <value>                           Maximum bytes of one native header, section or load-command table this reader decodes, and of the section names decoded from it (default 16 MiB)\n  --max-file-bytes <value>                                Largest stable artifact to admit, in bytes (default 512 MiB). Only max_scan_bytes of the image are searched (default: 536870912)\n  --max-scan-bytes <value>                                Total image bytes searched for markers (default 64 MiB), counted in scan order: sections without instructions first, then bytes outside sections, then instruction sections. It is not a file-offset window; when it stops the search, coverage is partial (default: 67108864)\n  --max-version-bytes <value>                             JSON bytes of distinct stated versions kept across all markers (default 64 KiB). A compiler states one version; when the next string would pass this, the search stops there and coverage is partial (default: 65536)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in o\n[truncated — see `{tool} {cmd} --help`]'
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
