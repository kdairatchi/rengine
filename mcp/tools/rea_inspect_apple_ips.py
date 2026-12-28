# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-apple-ips`.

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
_CMD = "inspect-apple-ips"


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
            "Additional flags to pass to `rea inspect-apple-ips`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_apple_ips"
    title = "rea inspect-apple-ips"
    description = 'Inspect an Apple .ips crash report without executing a target\n\n--- rea inspect-apple-ips --help ---\nrea inspect-apple-ips — Inspect an Apple .ips crash report without executing a target\n\nUsage: rea inspect-apple-ips <path> [options]\n\nArguments:\n  path  Local Apple .ips crash report\n\nOptions:\n  --max-file-bytes <value>          Maximum stable artifact bytes to read (default 1 MiB) (default: 1048576)\n  --max-threads <value>             Maximum threads to examine; exceeding the budget fails without partial success (default: 256)\n  --max-frames <value>              Maximum frames across every thread; exceeding the budget fails without partial success (default: 8192)\n  --max-images <value>              Maximum usedImages rows to examine; exceeding the budget fails without partial success (default: 1024)\n  --max-registers <value>           Maximum threadState register slots across every thread; exceeding the budget fails without partial success (default: 16384)\n  --max-integer-text-bytes <value>  Conservative UTF-16 byte allowance for all retained decimal/hex integer text, including derived addresses (default 8 MiB, maximum 64 MiB); checked before conversion and allocation (default: 8388608)\n  --join-path <string>              Optional local Mach-O executable or dSYM whose slice LC_UUID matches report images\n  --max-join-bytes <value>          Maximum stable artifact bytes read from join_path (default 64 MiB) (default: 67108864)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help     \n[truncated — see `{tool} {cmd} --help`]'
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
