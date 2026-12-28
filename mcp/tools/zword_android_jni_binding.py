# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword android-jni-binding`.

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

_TOOL_BIN = "zword"
_CMD = "android-jni-binding"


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
            "Additional flags to pass to `zword android-jni-binding`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_android_jni_binding"
    title = "zword android-jni-binding"
    description = "Match a DEX native declaration to a named ELF export in the same APK\n\n--- zword android-jni-binding --help ---\nMatch a DEX native declaration to a named ELF export in the same APK\n\nUsage: zword android-jni-binding [OPTIONS] <BINARY_ID> <DEX_MEMBER_INDEX> <ELF_MEMBER_INDEX> <CLASS_INDEX> <METHOD_INDEX>\n\nArguments:\n  <BINARY_ID>         SHA-256 of the imported APK\n  <DEX_MEMBER_INDEX>  Index of the selected DEX in the original APK\n  <ELF_MEMBER_INDEX>  Index of the selected ABI's ELF library in the original APK\n  <CLASS_INDEX>       Class definition index within the selected DEX\n  <METHOD_INDEX>      Global method index within the selected DEX\n\nOptions:\n      --store <STORE>  [default: .zword]\n  -h, --help           Print help"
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
