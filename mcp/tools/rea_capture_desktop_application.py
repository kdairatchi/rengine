# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea capture-desktop-application`.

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
_CMD = "capture-desktop-application"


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
            "Additional flags to pass to `rea capture-desktop-application`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_capture_desktop_application"
    title = "rea capture-desktop-application"
    description = "Launch a Linux desktop application, watch it while it is used and record its windows and state at checkpoints read from stdin\n\n--- rea capture-desktop-application --help ---\nrea capture-desktop-application — Launch a Linux desktop application, watch it while it is used and record its windows and state at checkpoints read from stdin\n\nUsage: rea capture-desktop-application [options]\n\nOptions:\n  --library-policy <value>        JSON dependency inventory budgets: libraries (default 512, also per-image DT_NEEDED entries), search_path_entries (16 distinct offsets per DT_RUNPATH/DT_RPATH kind), string_bytes (4096 per string including NUL), table_bytes (1048576 per ELF program/dynamic table). Positive safe integers; applies to this capture without restart. Does not raise content or query-output budgets.\n  --desktop-entry <string>        Desktop entry id (org.xfce.mousepad) or absolute .desktop path\n  --executable <string>           Executable path or program name on PATH, instead of a desktop entry\n  --argument <array>              Argument appended to the launch command (repeatable)\n  --output <string>               New or empty directory for capture.json and retained content\n  --state-path <array>            File or directory whose starting content is retained in addition to the application's state directories; a file brings its SQLite write-ahead log and rollback journal (repeatable)\n  --exclude <array>               Path left out of every checkpoint walk (repeatable)\n  --max-duration-seconds <value>  Stop the session after this many seconds (default: 3600)\n  --max-entries <value>           Maximum paths recorded per checkpoint walk (default: 250000)\n  --max-file-bytes <value>        Largest file whose content is retained (default: 67108864)\n  --max-content-bytes <value>     Total retained content (default: 1073741824)\n  --package-file <string>         The .deb file the application was installed from; its control fields, SHA-256 and size are reco\n[truncated — see `{tool} {cmd} --help`]"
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
