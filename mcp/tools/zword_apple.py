# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `zword apple`.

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
_CMD = "apple"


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
            "Additional flags to pass to `zword apple`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "zword_apple"
    title = "zword apple"
    description = "Apple platform operations: IPSW/OTA components, AEA/pbzx/Apple Archive, RTKit firmware, APFS volumes, snapshots, paths and file reads\n\n--- zword apple --help ---\nApple platform operations: IPSW/OTA components, AEA/pbzx/Apple Archive, RTKit firmware, APFS volumes, snapshots, paths and file reads\n\nUsage: zword apple [OPTIONS] <PATH> <OPERATION>\n\nArguments:\n  <PATH>       \n  <OPERATION>  components, identify, firmware, volumes, snapshots, list, stat, read, decode_pbzx, archive_entry, aea_inspect, aea_decrypt, aea_dmg_volume\n\nOptions:\n      --member <MEMBER>\n          ZIP (IPSW) member to read in place, for the aea_* operations\n      --aea-key <AEA_KEY>\n          AEA archive key: 64 hex digits, base64, or a key file path\n      --aea-private-key <AEA_PRIVATE_KEY>\n          PEM P-256 private key that unwraps the archive's fcs-response key\n      --volume-oid <VOLUME_OID>\n          \n      --snapshot-xid <SNAPSHOT_XID>\n          \n      --file <FILE>\n          \n      --inode <INODE>\n          \n      --index <INDEX>\n          \n      --offset <OFFSET>\n          \n      --limit <LIMIT>\n          \n      --no-firmlinks\n          \n      --output-dir <OUTPUT_DIR>\n          [default: .zword/objects]\n      --max-bytes <MAX_BYTES>\n          [default: 1073741824]\n      --max-scan-bytes <MAX_SCAN_BYTES>\n          Archive-entry scan budget, default 1 GiB and maximum 64 GiB\n  -h, --help\n          Print help"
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
