# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-il2cpp-metadata`.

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
_CMD = "inspect-il2cpp-metadata"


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
            "Additional flags to pass to `rea inspect-il2cpp-metadata`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_il2cpp_metadata"
    title = "rea inspect-il2cpp-metadata"
    description = "Inventory IL2CPP global-metadata.dat names, owners and string literals, optionally linking method addresses from the native binary\n\n--- rea inspect-il2cpp-metadata --help ---\nrea inspect-il2cpp-metadata — Inventory IL2CPP global-metadata.dat names, owners and string literals, optionally linking method addresses from the native binary\n\nUsage: rea inspect-il2cpp-metadata <path> [options]\n\nArguments:\n  path  Local global-metadata.dat (version 24, 27, 29, 31 or 39)\n\nOptions:\n  --detail <complete|summary>            Omit for complete Evidence when it fits the agent result budget (32768 compact JSON bytes by default, about 11k tokens) and its summary otherwise; complete always delivers everything; summary needs --evidence_output\n  --binary <string>                      Matching native binary (Mach-O GameAssembly.dylib, PE GameAssembly.dll or ELF libil2cpp.so) to link method addresses; read only\n  --architecture <arm64|amd64>           Slice of a universal Mach-O binary\n  --generic-instances                    Also link generic method instances (Type<Args>$$Method<Args>) and include them in --ghidra-seeds; needs --binary\n  --max-file-bytes <value>               Maximum bytes read from global-metadata.dat (default and maximum 268435456)\n  --max-output-bytes <value>             Maximum encoded UTF-8 bytes for the retained complete IL2CPP metadata report (default and maximum 67108864)\n  --max-binary-bytes <value>             Maximum bytes read from --binary (default and maximum 1073741824); needs --binary\n  --max-structure-bytes <value>          Maximum bytes of one native header, section or load-command table decoded from --binary, and of its decoded section names (default 16777216, up to 536870912); needs --binary\n  --max-native-index-bytes <value>       Estimated bytes for an ELF --binary's relocated-pointer index (default 1073741824); raise when linking stops at this allowance; needs --binary\n  --max-native-type-text-bytes <value>   Maximum UTF-8 \n[truncated — see `{tool} {cmd} --help`]"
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
