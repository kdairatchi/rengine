# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword firmware`.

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
_CMD = "firmware"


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
            "Additional flags to pass to `zword firmware`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_firmware"
    title = "zword firmware"
    description = "Apple boot-chain, SEP and platform firmware: inspect, components, sep-apps, iboot-symbols, devicetree, trustcache, im4m, decrypt, select\n\n--- zword firmware --help ---\nApple boot-chain, SEP and platform firmware: inspect, components, sep-apps, iboot-symbols, devicetree, trustcache, im4m, decrypt, select\n\nUsage: zword firmware [OPTIONS] <OPERATION> <INPUT>\n\nArguments:\n  <OPERATION>\n          Possible values:\n          - inspect:       Version, base and evidence, layout, children and encryption state\n          - components:    Identities of an IPSW or firmware directory and their component paths\n          - sep-apps:      SEP firmware children (kernel, apps, shared libraries) and cross calls\n          - iboot-symbols: iBoot console commands, env defaults, tasks, labels or source paths\n          - devicetree:    DeviceTree node paths, or one node's decoded properties\n          - trustcache:    Trust cache entries\n          - im4m:          IM4M manifest properties and component digests\n          - decrypt:       Decrypt an IM4P with a user-supplied IV+key into a new store object\n          - select:        Pin a firmware image or SEP child for find/decompile/xrefs/callers/sweep\n\n  <INPUT>\n          Input file or directory. For select, a binary ID or a path to import\n\nOptions:\n      --against <AGAINST>\n          For im4m: an IPSW or firmware directory to match digests against\n\n      --store <STORE>\n          [default: .zword]\n\n      --base <BASE>\n          Load base (0x...) overriding inference for raw images. For a GBA ROM, 0x2000000 maps a multiboot program where the BIOS puts it\n\n      --arch <ARCH>\n          aarch64 or arm to override the instruction guess; cortex-m with --base for raw flash; m68k or m68020 with --base for a raw 68000-family image; gba for a Game Boy Advance ROM whose header is not recognized\n\n      --entry <ENTRY>\n          m68k/m68020/gba: an address of code (0x...); repeat for several. For a GBA ROM bit 0 selects Th\n[truncated — see `{tool} {cmd} --help`]"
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
