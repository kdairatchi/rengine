# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-maven-gradle-metadata`.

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
_CMD = "inspect-maven-gradle-metadata"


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
            "Additional flags to pass to `rea inspect-maven-gradle-metadata`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_maven_gradle_metadata"
    title = "rea inspect-maven-gradle-metadata"
    description = 'Inspect a Maven POM or Gradle module-metadata document without running Maven or Gradle\n\n--- rea inspect-maven-gradle-metadata --help ---\nrea inspect-maven-gradle-metadata — Inspect a Maven POM or Gradle module-metadata document without running Maven or Gradle\n\nUsage: rea inspect-maven-gradle-metadata <path> [options]\n\nArguments:\n  path  Local Maven pom.xml or Gradle .module metadata file\n\nOptions:\n  --max-file-bytes <value>  Maximum stable artifact bytes to read; exceeding the budget fails without partial success (default: 1048576)\n  --report-limits <value>   Report expansion allowances for this call (positive counts): dependency_rows (dependency plus constraint rows), variants (Gradle variants), exclusions, rejected_versions (Gradle rich-version rejection entries), unresolved_records (property-reference and coordinate-gap records), xml_nodes (POM XML nodes), repeated_variant_name_chars (variant-name characters repeated across rows). A refusal reports the field in details.limit.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --no-retain                                 Write no over-budget result to the retained-Evidence cache\n  --schema                                    Show JSON Schema for command\n  --token-count                               Print token count of output (instead of output)\n  --token-limit <n>      \n[truncated — see `{tool} {cmd} --help`]'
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
