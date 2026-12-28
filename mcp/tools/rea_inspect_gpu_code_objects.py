# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-gpu-code-objects`.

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
_CMD = "inspect-gpu-code-objects"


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
            "Additional flags to pass to `rea inspect-gpu-code-objects`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_gpu_code_objects"
    title = "rea inspect-gpu-code-objects"
    description = 'Inspect embedded CUDA/HIP targets and selected static kernel metadata\n\n--- rea inspect-gpu-code-objects --help ---\nrea inspect-gpu-code-objects — Inspect embedded CUDA/HIP targets and selected static kernel metadata\n\nUsage: rea inspect-gpu-code-objects <path> [options]\n\nArguments:\n  path  Local ELF/PE, CUDA fatbin, CUBIN, PTX or HIP bundle\n\nOptions:\n  --analysis <inventory|kernels>  Inventory GPU targets or decode selected kernel metadata (default: inventory)\n  --expected-sha256 <string>      Inventory SHA-256 as 64 lowercase hex digits; required with --object-ids\n  --object-ids <string>           JSON array of exact object IDs to decode\n  --targets <string>              JSON array of exact target declarations to decode\n  --max-object-bytes <value>      Maximum bytes per GPU object read or decoded buffer (default and maximum 134217728)\n  --max-work-bytes <value>        Maximum aggregate payload input, decoded output, native-section, and AMDGPU note/structure bytes per inspection (default and maximum 536870912)\n  --max-report-bytes <value>      Maximum bytes for retained GPU report facts, PTX text, Clang directories, and CUDA temporary indexes (default and maximum 16777216)\n  --max-metadata-bytes <value>    Maximum AMDGPU ELF note and MessagePack metadata bytes (default and maximum 8388608)\n  --max-structure-bytes <value>   Maximum bytes of one native ELF/PE section table or decoded section names (default 16777216, up to 536870912)\n  --max-parser-entries <value>    Maximum entries per Clang bundle directory, PTX kernel/parameter list, or AMDGPU container (default and maximum 65536)\n  --max-parser-visits <value>     Maximum aggregate CUDA record/symbol visits or AMDGPU MessagePack values per code object (default and maximum 262144)\n  --max-token-bytes <value>       Maximum bytes per Clang bundle ID, PTX token, or AMDGPU MessagePack scalar (default and maximum 65536)\n  --detail <comple\n[truncated — see `{tool} {cmd} --help`]'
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
