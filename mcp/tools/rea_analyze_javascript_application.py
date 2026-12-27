# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea analyze-javascript-application`.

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
_CMD = "analyze-javascript-application"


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
            "Additional flags to pass to `rea analyze-javascript-application`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_analyze_javascript_application"
    title = "rea analyze-javascript-application"
    description = 'Statically reconstruct a local JavaScript/Electron application\n\n--- rea analyze-javascript-application --help ---\nrea analyze-javascript-application — Statically reconstruct a local JavaScript/Electron application\n\nUsage: rea analyze-javascript-application <path> [options]\n\nArguments:\n  path  ASAR or extracted application path\n\nOptions:\n  --artifact-format <auto|asar|directory>        Application artifact format (default: auto)\n  --integrity-policy <fail|record-and-continue>  Behavior when declared application integrity does not match (default: fail)\n  --source-path <array>                          Exact relevant file paths from the artifact inventory, relative to the application root, analyzed in first-request order before unselected scopes; no globs or implicit dependencies. Omit to analyze all sources. (repeat the flag for each value)\n  --semantic-analysis <complete|structure-only>  complete (default) builds semantic analysis for every selected source; structure-only returns static and application-graph facts without semantic analysis.\n  --semantic-precision <string>                  Inline JSON or JSON file with per-source semantic_precision evaluator budgets; independent of graph retention and worker memory.\n  --max-semantic-nodes <value>                   Maximum retained semantic nodes across the application; defaults to 100000. Worker heap and parent result admission remain enforced.\n  --max-semantic-nodes-per-file <value>          Maximum retained semantic nodes per source file; defaults to 20000, additionally bounded by max_semantic_nodes and memory/transfer limits.\n  --max-semantic-unknowns <value>                Maximum retained semantic unknown records across the application; defaults to 100000. Omitted emission occurrences are counted by family and reason.\n  --max-semantic-unknowns-per-file <value>       Maximum retained semantic unknown records per source file; defau\n[truncated — see `{tool} {cmd} --help`]'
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
