# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-packet-capture`.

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
_CMD = "inspect-packet-capture"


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
            "Additional flags to pass to `rea inspect-packet-capture`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_packet_capture"
    title = "rea inspect-packet-capture"
    description = "Inspect an existing packet capture with caller-supplied TShark\n\n--- rea inspect-packet-capture --help ---\nrea inspect-packet-capture — Inspect an existing packet capture with caller-supplied TShark\n\nUsage: rea inspect-packet-capture <path> [options]\n\nArguments:\n  path  Local packet capture\n\nOptions:\n  --producer-limits <value>  JSON producer budget overrides. Keys and units follow this operation's producer_limits contract; changes apply on this call without restart and preserve tighter inherited OS limits.\n  --fields <array>           TShark field names to return, e.g. ip.addr, usb.endpoint_address, btatt.opcode; frame.number is always included (repeat the flag for each value)\n  --display-filter <string>  Optional Wireshark display filter (-Y), applied within the read limit (default: null)\n  --decode-as <array>        Explicit TShark decode-as selections, e.g. tcp.port==8888,http (repeat the flag for each value)\n  --packet-limit <value>     Maximum input packets to read before filtering; omitted scans to EOF within resource limits (default: null)\n  --two-pass                 Use two-pass analysis for fields requiring later packets; false requests a single pass (default: true)\n  --match-offset <value>     Skip this many matching packets after filtering (default: 0)\n  --match-limit <value>      Returned matching frames per page; default 50\n  --all-matches              Return all remaining matching frames instead of a bounded page\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output                               Show full output envelope\n  --help      \n[truncated — see `{tool} {cmd} --help`]"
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
