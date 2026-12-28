# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-api-contract`.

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
_CMD = "inspect-api-contract"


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
            "Additional flags to pass to `rea inspect-api-contract`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_api_contract"
    title = "rea inspect-api-contract"
    description = 'Inspect local OpenAPI JSON or GraphQL SDL declarations and field bindings offline\n\n--- rea inspect-api-contract --help ---\nrea inspect-api-contract — Inspect local OpenAPI JSON or GraphQL SDL declarations and field bindings offline\n\nUsage: rea inspect-api-contract <path> [options]\n\nArguments:\n  path  Local OpenAPI JSON or GraphQL SDL path\n\nOptions:\n  --max-file-bytes <value>                      Maximum bytes per input document (up to 32 MiB); reply paging does not increase parser allowances (default: 33554432)\n  --detail <complete|summary>                   Omit for complete Evidence when it fits the agent result budget (32768 compact JSON bytes by default, about 11k tokens) and its summary otherwise; complete always delivers everything; summary needs --evidence_output\n  --contract-format <openapi-json|graphql-sdl>  Input API contract syntax: OpenAPI JSON or GraphQL SDL (default: openapi-json)\n  --view <string>                               JSON api-contract or graphql-contract page; requires --detail summary and --evidence_output\n  --operations-path <string>                    Local operation/fragment document, only with --contract-format graphql-sdl\n  --evidence_output <string>                    Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Pri\n[truncated — see `{tool} {cmd} --help`]'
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
