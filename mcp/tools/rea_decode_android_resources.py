# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea decode-android-resources`.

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
_CMD = "decode-android-resources"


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
            "Additional flags to pass to `rea decode-android-resources`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_decode_android_resources"
    title = "rea decode-android-resources"
    description = "Decode one APK's manifest, metadata, and string resources with apktool\n\n--- rea decode-android-resources --help ---\nrea decode-android-resources — Decode one APK's manifest, metadata, and string resources with apktool\n\nUsage: rea decode-android-resources <path> [options]\n\nArguments:\n  path  Local APK file to decode\n\nOptions:\n  --strings                               Include string resources; use --no-strings to skip projecting them (default: true)\n  --string-offset <value>                 Zero-based offset into valid parsed strings in each selected table, default 0. Retry the same APK and locale with the returned page.next_offset to retrieve later strings; verify target.sha256 across calls.\n  --string-limit <value>                  Maximum strings returned per selected table, default 2000. Applies on this decode; no restart. Independent of XML read and aggregate output budgets.\n  --max-total-strings <value>             Aggregate returned string copies, default 10000. The legacy multi-locale shape charges the primary strings twice; string_tables_only avoids that copy. Raise this or select fewer locales when exhausted.\n  --max-string-table-bytes <value>        UTF-8 source byte admission for each strings.xml, default 8388608. Raise this and, when necessary, max_total_string_table_bytes to retry an oversized table. Applies on the next decode; no restart.\n  --max-total-string-table-bytes <value>  Aggregate XML bytes read across distinct physical string tables, default 33554432. Raise this or select fewer locales. Does not raise per-table admission or string output budgets.\n  --string-tables-only                    Return selected strings only in string_tables, leaving top-level strings empty. Omit to preserve the primary strings field.\n  --locale <string>                       Project strings from res/values-<locale>/strings.xml instead of the default table\n  --locales <array>           \n[truncated — see `{tool} {cmd} --help`]"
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
