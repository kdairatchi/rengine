# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea recover-protobuf-descriptors`.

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
_CMD = "recover-protobuf-descriptors"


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
            "Additional flags to pass to `rea recover-protobuf-descriptors`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_recover_protobuf_descriptors"
    title = "rea recover-protobuf-descriptors"
    description = 'Recover protobuf FileDescriptorProtos and a FileDescriptorSet from a managed assembly without loading it\n\n--- rea recover-protobuf-descriptors --help ---\nrea recover-protobuf-descriptors — Recover protobuf FileDescriptorProtos and a FileDescriptorSet from a managed assembly without loading it\n\nUsage: rea recover-protobuf-descriptors <path> [options]\n\nArguments:\n  path  Local managed PE assembly\n\nOptions:\n  --max-snapshot-bytes <value>                 Maximum eagerly retained PE snapshot bytes; omitted means 134217728. Raise for the next call to admit the same larger complete file; no restart. This does not raise metadata representation or host memory.\n  --max-metadata-representation-bytes <value>  Maximum accounted metadata, CIL and projected JSON bytes; omitted means 67108864. Raise for the next call after resource-limit coverage, or select fewer type_names for member inspection. No restart; snapshot, transport and host memory limits remain independent.\n  --max-descriptor-bytes <value>               Maximum decoded FileDescriptorProto bytes to retain across the assembly; exceeding it fails without partial success (default: 67108864)\n  --max-descriptor-depth <value>               Maximum message nesting within one descriptor; exceeding it fails without partial success (default: 100)\n  --detail <complete|summary>                  Omit for complete Evidence when it fits the agent result budget (32768 compact JSON bytes by default, about 11k tokens) and its summary otherwise; complete always delivers everything; summary needs --evidence_output\n  --evidence_output <string>                   Save complete Evidence as a bundle; required for summary delivery. Never overwrites.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          Comma-separated row fields for --format csv or tsv, in output order\n  --filter-output <keys>                      \n[truncated — see `{tool} {cmd} --help`]'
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
