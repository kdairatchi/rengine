# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-yara-matches`.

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
_CMD = "inspect-yara-matches"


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
            "Additional flags to pass to `rea inspect-yara-matches`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_yara_matches"
    title = "rea inspect-yara-matches"
    description = 'Scan a local file with caller-supplied YARA rule files using the installed yara or YARA-X yr command\n\n--- rea inspect-yara-matches --help ---\nrea inspect-yara-matches — Scan a local file with caller-supplied YARA rule files using the installed yara or YARA-X yr command\n\nUsage: rea inspect-yara-matches <path> [options]\n\nArguments:\n  path  Local file to scan\n\nOptions:\n  --rule-paths <array>          Local YARA rule source files (repeat the flag for each value)\n  --fast-scan                   Pass yara --fast-scan: stop at the first match of each string, so string match counts are lower bounds\n  --max-matches <value>         String matches retained inline across all rules; later matches are counted but not listed (default 256, range 1..100000). Overrides yara.max_matches for this call.\n  --max-output-bytes <value>    Bytes of yara stdout parsed, and of stderr retained; exceeding it stops the scan (default 67108864, range 4096..1073741824). Overrides yara.max_output_bytes for this call.\n  --command-timeout-ms <value>  Deadline in milliseconds for the yara command (default 60000, range 1..2147483647). Overrides yara.command_timeout_ms for this call.\n  --max-file-bytes <value>      Largest scanned file or rule file admitted (default 2147483648 bytes)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                                      Shorthand for --format json\n  --llms, --llms-full                         Print LLM-readable manifest\n  --no-retain                    \n[truncated — see `{tool} {cmd} --help`]'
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
