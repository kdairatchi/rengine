# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword strings`.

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
_CMD = "strings"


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
            "Additional flags to pass to `zword strings`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_strings"
    title = "zword strings"
    description = 'Page or search ASCII, UTF-8, and UTF-16LE strings of a native image\n\n--- zword strings --help ---\nPage or search ASCII, UTF-8, and UTF-16LE strings of a native image\n\nUsage: zword strings [OPTIONS] <BINARY_ID>\n\nArguments:\n  <BINARY_ID>  Binary ID, or a path to a local file, which is imported on first use\n\nOptions:\n      --index-id <INDEX_ID>      Pinned string index ID. Defaults to the index for the current profile\n      --query <QUERY>            Substring that the string must contain\n      --ignore-case              Compare the substring without regard to case\n      --min-length <MIN_LENGTH>  Minimum number of decoded characters [default: 4]\n      --encoding <ENCODING>      One of ascii, utf8, or utf16le\n      --section <SECTION>        Exact section or segment name\n      --address <ADDRESS>        Hexadecimal virtual address inside the string\n      --offset <OFFSET>          [default: 0]\n      --store <STORE>            [default: .zword]\n      --limit <LIMIT>            [default: 32]\n  -h, --help                     Print help'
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
