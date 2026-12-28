# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea extract-uefi-firmware`.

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
_CMD = "extract-uefi-firmware"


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
            "Additional flags to pass to `rea extract-uefi-firmware`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_extract_uefi_firmware"
    title = "rea extract-uefi-firmware"
    description = 'Extract selected UEFI firmware bytes with provenance and decode gaps\n\n--- rea extract-uefi-firmware --help ---\nrea extract-uefi-firmware — Extract selected UEFI firmware bytes with provenance and decode gaps\n\nUsage: rea extract-uefi-firmware <path> <outputDirectory> [options]\n\nArguments:\n  path             Local UEFI firmware image\n  outputDirectory  Absent output directory; parent must exist\n\nOptions:\n  --max-depth <value>         Nesting depth for sections and volumes inside compressed payloads (default: 3)\n  --max-volumes <value>       Maximum firmware volumes mapped before partial coverage (default: 512)\n  --max-files <value>         Maximum FFS files mapped before partial coverage (default: 20000)\n  --max-output-bytes <value>  Maximum total bytes of published files (default: 268435456)\n  --max-output-files <value>  Maximum number of published files (default: 10000)\n  --include-compressed        Publish recognized-but-undecodable compressed payloads as raw blobs; decoding gaps stay explicit (default: true)\n  --volume-offset <value>     Extract one firmware volume at this byte offset\n  --file-offset <value>       Extract one FFS file at this byte offset\n  --section-offset <value>    Extract one section at this byte offset\n  --source-stream <string>    Carrier logical path for a decoded offset, or flash for the original image. Requires one target offset.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help                                      Show help\n  --json                            \n[truncated — see `{tool} {cmd} --help`]'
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
