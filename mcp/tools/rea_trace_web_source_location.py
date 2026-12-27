# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea trace-web-source-location`.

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
_CMD = "trace-web-source-location"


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
            "Additional flags to pass to `rea trace-web-source-location`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_trace_web_source_location"
    title = "rea trace-web-source-location"
    description = 'Trace one retained script position through an explicitly selected local source map\n\n--- rea trace-web-source-location --help ---\nrea trace-web-source-location — Trace one retained script position through an explicitly selected local source map\n\nUsage: rea trace-web-source-location <manifestPath> <scriptIndex> <sourceMapPath> <sourceMapUrl> <line> <column> [options]\n\nArguments:\n  manifestPath   export_web_scripts manifest path; a relative path resolves against the current directory\n  scriptIndex    Zero-based manifest script index\n  sourceMapPath  Local source-map path, not fetched; a relative path resolves against the current directory\n  sourceMapUrl   Explicit source-map URL context used to resolve original source names\n  line           One-based generated line\n  column         Zero-based UTF-16 generated column\n\nOptions:\n  --source-map-bytes <value>             Local source-map byte admission; default 8388608. Applies before reading and again in the codec.\n  --source-map-output-bytes <value>      Complete encoded request/reply or fetched-map representation budget; default 33554432.\n  --source-map-decoded-rows <value>      Generated-row admission before codec allocation; default 262144.\n  --source-map-decoded-segments <value>  Mapping-segment admission before codec allocation; default 262144.\n  --source-map-decoded-records <value>   Shared structural record admission, including declarations, rows, segments and sections; default 262144.\n  --source-map-section-depth <value>     Indexed-section nesting admission; default 64. Each retained section also consumes the shared structural-record budget.\n  --source-map-codec-heap-mib <value>    Local codec old-generation heap request in MiB; default 192. Independent of byte/record budgets and client receive limits.\n  --decode-timeout-ms <value>            Source-map decode deadline in milliseconds (default 20000), for the owned codec process. Omitted means\n[truncated — see `{tool} {cmd} --help`]'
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
