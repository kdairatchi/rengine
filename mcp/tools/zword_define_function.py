# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword define-function`.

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

_TOOL_BIN = "zword"
_CMD = "define-function"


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
            "Additional flags to pass to `zword define-function`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_define_function"
    title = "zword define-function"
    description = "Define function starts you know (from a trusted symbol list, say) so the function index, function-at, decompile and new sweeps treat them as functions. Saved with the binary's annotations, labelled user\n\n--- zword define-function --help ---\nDefine function starts you know (from a trusted symbol list, say) so the function index, function-at, decompile and new sweeps treat them as functions. Saved with the binary's annotations, labelled user\n\nUsage: zword define-function [OPTIONS] <TARGET>\n\nArguments:\n  <TARGET>  64-digit binary ID, or a path to a supported local executable. A path is imported on first use and its ID is returned\n\nOptions:\n      --budget-ms <BUDGET_MS>\n          Milliseconds of index preparation this call may spend before it returns status preparing. Defaults to 2000\n      --store <STORE>\n          [default: .zword]\n      --max-input-bytes <MAX_INPUT_BYTES>\n          [default: 34359738368]\n      --kext <KEXT>\n          Kernelcache only: the bundle identifier of the kext (or com.apple.kernel) to analyze. The target path may be an IM4P kernelcache, a raw kernelcache, or a kernel collection\n      --image <IMAGE>\n          When the target is a dyld shared cache path: the image to analyze, by index, install name, basename, or unique substring. Subcaches and the .symbols file beside the cache are imported with it\n      --no-annotations\n          Print the answer without the binary's saved annotations (names and comments set with `zword annotate`)\n      --no-types\n          Print a decompilation without the saved types (`zword types-apply`, `zword types-load`); annotated names are still shown\n      --no-classes\n          Print decompile, callers and callees without the C++ class facts (resolved virtual calls, Class::slot_N names) added at read time\n      --symbol-path <SYMBOL_PATH>\n          Local directories searched for a PE's PDB before decompile, separated by semicolons: plain directories or symbol stores (ROOT\\NAME\\GUIDAGE\\NAME). srv* entries add their local cache only; nothing is downloaded. D\n[truncated — see `{tool} {cmd} --help`]"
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
