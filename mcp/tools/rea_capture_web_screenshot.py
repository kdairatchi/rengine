# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea capture-web-screenshot`.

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
_CMD = "capture-web-screenshot"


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
            "Additional flags to pass to `rea capture-web-screenshot`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_capture_web_screenshot"
    title = "rea capture-web-screenshot"
    description = 'Capture one visible page viewport within the supplied origin scope\n\n--- rea capture-web-screenshot --help ---\nrea capture-web-screenshot — Capture one visible page viewport within the supplied origin scope\n\nUsage: rea capture-web-screenshot <endpoint> <targetId> [options]\n\nArguments:\n  endpoint  Literal loopback CDP endpoint: http://127.0.0.1:PORT, or ws://127.0.0.1:PORT/devtools/browser/ID.\n  targetId  Target ID from list-browser-targets\n\nOptions:\n  --allowed-origins <array>       Optional exact-origin filter (repeat the flag for each value)\n  --allowed-file-paths <array>    Exact local file paths whose file: pages may be listed and captured. Off when empty. (repeat the flag for each value)\n  --discovery-timeout-ms <value>  Loopback CDP HTTP discovery per-response deadline and browser-socket handshake plus discovery (Browser.getVersion, Target.getTargets) deadline in milliseconds (default 10000). Omitted means 10000 and applies on the next call. Separate from command_timeout_ms, the caller observation window, and the 5000 ms cleanup grace. Does not raise the fixed HTTP discovery document or WebSocket protocol byte budgets, which have no runtime override.\n  --command-timeout-ms <value>    CDP WebSocket handshake and per-command response deadline in milliseconds (default 20000). Omitted means 20000 and applies on the next call. deadlineExpired for a handshake or command is not the caller observation window, not the CDP discovery deadline (default 10000 ms, or discovery_timeout_ms where supported), and not the 5000 ms cleanup grace. It also bounds passive script-source collection and the inspection/source-join phase that share this deadline. Does not raise the fixed protocol, retained-event, or source byte budgets, or the cleanup grace, which have no runtime override.\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <field\n[truncated — see `{tool} {cmd} --help`]'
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
