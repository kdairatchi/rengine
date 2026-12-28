# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword libsig-build`.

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
_CMD = "libsig-build"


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
            "Additional flags to pass to `zword libsig-build`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_libsig_build"
    title = "zword libsig-build"
    description = "Build library signature sets from static libraries or object files (or --system: the libraries installed here) into the store\n\n--- zword libsig-build --help ---\nBuild library signature sets from static libraries or object files (or --system: the libraries installed here) into the store\n\nUsage: zword libsig-build [OPTIONS] [INPUTS]...\n\nArguments:\n  [INPUTS]...  Static libraries (.a, .lib, .rlib) or object files (.o, .obj)\n\nOptions:\n      --system                 Also build from the libraries installed on this machine (libc, libstdc++, libgcc, zlib, ...; MinGW and Rust when present)\n      --name <NAME>            The set's name (default: the file name without extension). One input only\n      --set-version <VERSION>  The set's version (default: sha256: and the input digest's first 12 hex digits). One input only\n      --output <OUTPUT>        Write the set to this file instead of the store. One input only\n      --store <STORE>          The store that keeps the sets [default: .zword]\n      --list                   List the store's sets and build nothing\n  -h, --help                   Print help"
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
