# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword dyld-cache`.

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
_CMD = "dyld-cache"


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
            "Additional flags to pass to `zword dyld-cache`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_dyld_cache"
    title = "zword dyld-cache"
    description = "Ask about a dyld shared cache by path: images, names, exports, pointers, stubs, callers, callees, strings, ObjC; `select` pins an image for decompile, xrefs, and sweeps\n\n--- zword dyld-cache --help ---\nAsk about a dyld shared cache by path: images, names, exports, pointers, stubs, callers, callees, strings, ObjC; `select` pins an image for decompile, xrefs, and sweeps\n\nUsage: zword dyld-cache [OPTIONS] <CACHE> <ACTION>\n\nArguments:\n  <CACHE>\n          The main cache file; subcaches and `.symbols` are found beside it\n\n  <ACTION>\n          Possible values:\n          - info:     Files, mappings with slide info versions, local symbols, ObjC tables\n          - images:   Page the image inventory; `query` filters install names by substring\n          - image:    One image's segments, sections, dependencies, and name sources\n          - symbols:  Names in an image by substring (or exact with `exact`), or the function containing `address`\n          - exports:  Exports of an image, including re-exports and resolvers\n          - resolve:  Where an address leads: decoded pointer and stub/island target\n          - pointers: Decoded pointers at consecutive slots from `address`\n          - callers:  Callers of `function` in its image, and in images that link it with `cross_image`\n          - callees:  Calls made by `function`, each resolved to `image!symbol`\n          - strings:  Strings containing `query` and the functions that form their address\n          - stubs:    Stubs of an image and where each leads\n          - objc:     ObjC optimization tables, selector references, classes\n          - select:   Pin the image as a stored cache-aware view and return its binary ID\n\nOptions:\n      --image <IMAGE>\n          Image: index from `dyld-cache <cache> images`, install name, basename, or unique substring\n\n      --sparse\n          Select a bounded sparse V3 view that stores verified ranges. The default is an in-place V2 view: the cache files are hashed, not copied\n\n      --copy\n          \n[truncated — see `{tool} {cmd} --help`]"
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
