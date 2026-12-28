# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword preview-native-functions`.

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
_CMD = "preview-native-functions"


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
            "Additional flags to pass to `zword preview-native-functions`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_preview_native_functions"
    title = "zword preview-native-functions"
    description = 'Preview known function starts from one private copy of a native image\n\n--- zword preview-native-functions --help ---\nPreview known function starts from one private copy of a native image\n\nUsage: zword preview-native-functions [OPTIONS] <PATH> <ADDRESSES>...\n\nArguments:\n  <PATH>          \n  <ADDRESSES>...  One to eight function addresses in hexadecimal, in output order\n\nOptions:\n      --fileset-ordinal <FILESET_ORDINAL>\n          Select a member of a Mach-O fileset\n      --max-instructions <MAX_INSTRUCTIONS>\n          Traversal instruction limit per function [default: 256]\n      --max-lines <MAX_LINES>\n          Pseudocode line limit per function [default: 64]\n      --evidence-instructions <EVIDENCE_INSTRUCTIONS>\n          Add up to 32 original instruction byte spans to observed (128 bytes per preview) [default: 0]\n      --evidence-address <EVIDENCE_ADDRESS>\n          Resume instruction evidence at this address; use the returned next_address\n      --max-input-bytes <MAX_INPUT_BYTES>\n          [default: 134217728]\n      --store <STORE>\n          Store used only to stage the private input copy [default: .zword]\n  -h, --help\n          Print help'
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
