# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword debug`.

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
_CMD = "debug"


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
            "Additional flags to pass to `zword debug`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_debug"
    title = "zword debug"
    description = "Connect to a live debug server you started (gdbserver, lldb-server gdbserver, QEMU's gdbstub) over a Unix socket path or the standard input and output of a command after `--`, run the --do actions in order (breakpoints, continue, step, registers, memory), and report each stop with zword's function and pseudocode line at the pc. zword makes no network connection and does not start the program itself\n\n--- zword debug --help ---\nConnect to a live debug server you started (gdbserver, lldb-server gdbserver, QEMU's gdbstub) over a Unix socket path or the standard input and output of a command after `--`, run the --do actions in order (breakpoints, continue, step, registers, memory), and report each stop with zword's function and pseudocode line at the pc. zword makes no network connection and does not start the program itself\n\nUsage: zword debug [OPTIONS] <TARGET> [-- <COMMAND>...]\n\nArguments:\n  <TARGET>      64-digit binary ID, or a path to a supported local executable. A path is imported on first use and its ID is returned\n  [COMMAND]...  The debug server command, run with its standard input and output as the connection, after `--` (for example -- gdbserver - ./prog). zword runs exactly this command, which starts the program\n\nOptions:\n      --budget-ms <BUDGET_MS>\n          Milliseconds of index preparation this call may spend before it returns status preparing. Defaults to 2000\n      --store <STORE>\n          [default: .zword]\n      --max-input-bytes <MAX_INPUT_BYTES>\n          [default: 34359738368]\n      --kext <KEXT>\n          Kernelcache only: the bundle identifier of the kext (or com.apple.kernel) to analyze. The target path may be an IM4P kernelcache, a raw kernelcache, or a kernel collection\n      --image <IMAGE>\n          When the target is a dyld shared cache path: the image to analyze, by index, install name, basename, or unique substring. Subcaches and the .symbols file beside the cache are imported with it\n      --no-annotations\n          Print the answer without the binary's saved annotations (names and comments set with `zword annotate`)\n      --no-types\n          Print a decompilation without the saved types (`zword types-apply`, `zword types-load`); annotated names are still sho\n[truncated — see `{tool} {cmd} --help`]"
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
