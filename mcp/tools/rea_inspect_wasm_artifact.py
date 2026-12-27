# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-wasm-artifact`.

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
_CMD = "inspect-wasm-artifact"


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
            "Additional flags to pass to `rea inspect-wasm-artifact`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_wasm_artifact"
    title = "rea inspect-wasm-artifact"
    description = 'Inspect an explicit local WASM artifact with WABT\n\n--- rea inspect-wasm-artifact --help ---\nrea inspect-wasm-artifact — Inspect an explicit local WASM artifact with WABT\n\nUsage: rea inspect-wasm-artifact <path> [options]\n\nArguments:\n  path  Local WASM artifact\n\nOptions:\n  --glue-paths <array>           Selected local JavaScript glue paths (repeat the flag for each value)\n  --candidate-paths <array>      Explicit local WASM candidates (repeat the flag for each value)\n  --max-artifact-paths <value>   Maximum paths in each auxiliary glue/candidate selection (default 16, range 1..4294967295, the runtime Array-length ceiling). Admission occurs before reading files or starting WABT. Applies to the next inspection without restart; byte budgets remain independent.\n  --max-interface-bytes <value>  Typed interface representation admission in bytes (default 33554432, range 1..536870888; maximum follows the runtime string ceiling). Applies on the next inspection or comparison without restart. Raising this does not restore facts omitted from previously produced partial Evidence; inspect again with a larger producer budget first.\n  --max-input-bytes <value>      Maximum bytes per selected module, candidate or glue file in bytes (default 8388608; maximum 536870888, the runtime representation limit). Applies to the next inspection; no restart. Does not raise the other byte budgets, command deadline, client receive budget or available host memory.\n  --max-tool-bytes <value>       Maximum bytes per caller-supplied WABT executable in bytes (default 67108864; maximum 9007199254740991, the runtime representation limit). Applies to the next inspection; no restart. Does not raise the other byte budgets, command deadline, client receive budget or available host memory.\n  --max-output-bytes <value>     Combined retained stdout/stderr per WABT command in bytes (default 33554432; maximu\n[truncated — see `{tool} {cmd} --help`]'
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
