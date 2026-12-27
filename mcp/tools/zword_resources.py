# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword resources`.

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
_CMD = "resources"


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
            "Additional flags to pass to `zword resources`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_resources"
    title = "zword resources"
    description = 'Page the resources of a PE file (.exe, .dll, .sys, .mui, ...): the type/name/language tree, decoded string and message tables, version info, manifests, dialogs, menus, the MUI configuration, and string or message IDs resolved across a base image and its .mui files\n\n--- zword resources --help ---\nPage the resources of a PE file (.exe, .dll, .sys, .mui, ...): the type/name/language tree, decoded string and message tables, version info, manifests, dialogs, menus, the MUI configuration, and string or message IDs resolved across a base image and its .mui files\n\nUsage: zword resources [OPTIONS] <PATH>\n\nArguments:\n  <PATH>  \n\nOptions:\n      --type <TYPE_FILTER>  Resource type: a number, a predefined name (string, RT_DIALOG) or a type name (MUI, TYPELIB)\n      --id <ID>             Resource name or ID (for RT_STRING, the block number)\n      --lang <LANG>         Language ID (1033 or 0x409)\n      --mui <MUI>           A .mui file to link with (repeatable); by default same-named .mui files under language folders beside the input are used\n      --no-auto-mui         Do not look for .mui files beside the input\n      --string <STRING>     Resolve a LoadString ID across the input and its .mui files\n      --message <MESSAGE>   Resolve a FormatMessage ID across the input and its .mui files\n      --decode              Decode each listed entry\n      --offset <OFFSET>     [default: 0]\n      --limit <LIMIT>       [default: 32]\n      --items <ITEMS>       Decoded items (strings, messages, controls) per entry [default: 64]\n      --hex <HEX>           Return raw bytes as hex: OFFSET:LENGTH (length at most 4096)\n  -h, --help                Print help'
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
