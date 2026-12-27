# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-dart-aot`.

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
_CMD = "inspect-dart-aot"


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
            "Additional flags to pass to `rea inspect-dart-aot`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_dart_aot"
    title = "rea inspect-dart-aot"
    description = 'Inspect one ABI\'s Dart AOT snapshot: sections, headers, and the string pool\n\n--- rea inspect-dart-aot --help ---\nrea inspect-dart-aot — Inspect one ABI\'s Dart AOT snapshot: sections, headers, and the string pool\n\nUsage: rea inspect-dart-aot <path> [options]\n\nArguments:\n  path  Local APK file carrying a Flutter AOT payload\n\nOptions:\n  --pool-policy <value>  Printable-run selection and budgets for this call: uri_limit=500 per URI category, token_limit=2000, run_bytes=1024, token_bytes=128; optional contains filters before bounded collection. Positive safe integers. Applies on the next call without restart. Does not raise APK, library, ELF or response limits. Omitted facts can be recovered with a narrower contains or larger relevant budget.\n  --apk-limits <value>   APK admission for this call; omitted fields use {"apk_bytes":2147483648,"metadata_read_bytes":8388608,"library_bytes":268435456,"extraction_bytes":805306368,"abi_count":32,"library_path_bytes":1024,"snapshot_hash_candidates":64}. apk_bytes bounds the private snapshot copy, metadata_read_bytes the ZIP directory reads, library_bytes each libapp.so/libflutter.so, extraction_bytes their total, abi_count and library_path_bytes the library inventory, and snapshot_hash_candidates distinct Dart snapshot hashes retained per libapp.so. A refusal reports the field in details.limit.\n  --abi <string>         Exact lib/ directory label reported by identify_flutter_build; defaults to arm64-v8a, x86_64, x86, armeabi-v7a, then remaining ABIs alphabetically\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])\n  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format\n  --full-output       \n[truncated — see `{tool} {cmd} --help`]'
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
