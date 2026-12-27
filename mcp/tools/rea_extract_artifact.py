# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea extract-artifact`.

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
_CMD = "extract-artifact"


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
            "Additional flags to pass to `rea extract-artifact`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_extract_artifact"
    title = "rea extract-artifact"
    description = "Extract all or selected regular artifact contents safely; DMG extraction is unavailable\n\n--- rea extract-artifact --help ---\nrea extract-artifact — Extract all or selected regular artifact contents safely; DMG extraction is unavailable\n\nUsage: rea extract-artifact <path> [options]\n\nArguments:\n  path  Application or package path\n\nOptions:\n  --artifact-limits <value>                        JSON artifact producer admissions: bun, dotnet_bundle, node_sea, godot, android_sparse_image, android_super_image, android_vbmeta, media_asset, android_dtbo, swf, and expanded_bytes. Omitted fields keep defaults; changes apply on the next call without restart. Independent of summary/paging and client delivery limits.\n  --integrity-policy <fail|record-and-continue>    Behavior when declared artifact integrity does not match (default: fail)\n  --output-root <string>                           Absolute destination path on the REA host. It must not exist and its parent must exist. Omit to use a fresh temporary directory. Successful output persists after the call.\n  --occurrence-id <array>                          Inventory occurrence ID to extract (repeatable); omit to extract all regular entries\n  --detail <complete|summary>                      Omit for complete Evidence when it fits the agent result budget (32768 compact JSON bytes by default, about 11k tokens) and its summary otherwise; complete always delivers everything; summary needs --evidence_output\n  --target-format <esp-flash-image|esp8266-image>  Read the target as an ESP flash dump (esp-flash-image; required with --flash-offset or --partition-table-offset) or as an ESP8266 firmware image (esp8266-image, never detected because it shares the ESP32 image magic)\n  --flash-offset <string>                          Flash address (0xhex) of the dump's first byte\n  --partition-table-offset <string>                Flash address (0xhex, a multiple of 0x1000) of t\n[truncated — see `{tool} {cmd} --help`]"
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
