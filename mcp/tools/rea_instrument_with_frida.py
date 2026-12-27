# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea instrument-with-frida`.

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
_CMD = "instrument-with-frida"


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
            "Additional flags to pass to `rea instrument-with-frida`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_instrument_with_frida"
    title = "rea instrument-with-frida"
    description = 'Run one Frida script against a selected process and detach. Provide exactly one of --script or --script-file.\n\n--- rea instrument-with-frida --help ---\nrea instrument-with-frida — Run one Frida script against a selected process and detach. Provide exactly one of --script or --script-file.\n\nUsage: rea instrument-with-frida <attach|spawn> <target> [options]\n\nArguments:\n  mode    Attach to a PID or spawn a program\n  target  Process ID for attach or program path for spawn\n\nOptions:\n  --capture-session-bytes <value>       Session retention bytes including encoded payloads; select before starting the experiment\n  --capture-message-type-bytes <value>  Retained bytes per Frida message type\n  --capture-message-text-bytes <value>  Retained bytes per Frida error text field\n  --capture-json-nodes <value>          Retained JSON nodes per Frida payload\n  --capture-json-depth <value>          Retained JSON nesting depth per Frida payload\n  --device-id <string>                  Frida device identifier\n  --remote-address <string>             Remote Frida host address, optionally with a port\n  --token <string>                      Remote authentication token\n  --certificate <string>                Remote TLS certificate\n  --origin <string>                     Remote connection origin\n  --keepalive-interval <value>          Remote keepalive interval in seconds\n  --argument <array>                    Arguments passed to a spawned target (repeat the flag for each value)\n  --script <string>                     Inline JavaScript to load. Provide exactly one of --script or --script-file.\n  --script-file <string>                Path to JavaScript source file. Provide exactly one of --script or --script-file.\n  --duration-ms <value>                 Instrumentation duration in milliseconds (default: 1000)\n\nCustom Global Options:\n  --timings  Write measured command timing to stderr.\n\nGlobal Options:\n  --columns <fields>                          C\n[truncated — see `{tool} {cmd} --help`]'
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
