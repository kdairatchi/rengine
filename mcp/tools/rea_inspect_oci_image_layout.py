# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `rea inspect-oci-image-layout`.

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
_CMD = "inspect-oci-image-layout"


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
            "Additional flags to pass to `rea inspect-oci-image-layout`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "rea_inspect_oci_image_layout"
    title = "rea inspect-oci-image-layout"
    description = "Inspect an OCI image-layout directory: indexes, manifests, config, layers and blob digests, without decompressing layers or contacting a registry\n\n--- rea inspect-oci-image-layout --help ---\nrea inspect-oci-image-layout — Inspect an OCI image-layout directory: indexes, manifests, config, layers and blob digests, without decompressing layers or contacting a registry\n\nUsage: rea inspect-oci-image-layout <path> [options]\n\nArguments:\n  path  Local OCI image-layout directory\n\nOptions:\n  --include-env-values            Include config Env values; use --no-include-env-values to leave each value null and keep only the names (default: true)\n  --max-json-bytes <value>        Maximum bytes to decode for one JSON document (oci-layout, index, manifest, or config; default 1 MiB) (default: 1048576)\n  --max-blob-bytes <value>        Maximum bytes to hash for one referenced blob (default 64 MiB) (default: 67108864)\n  --max-entries <value>           Maximum directory entries to examine; exceeding the budget fails without partial success (default: 4096)\n  --max-descriptors <value>       Maximum index, manifest and layer descriptors to decode across the layout, counted per reference so shared layers count once per manifest; exceeding the budget fails without partial success (default: 65536)\n  --max-config-bytes <value>      Maximum serialized bytes of config-derived image facts across the layout, counted once per image so a shared config counts once per manifest that uses it (default 64 MiB); exceeding the budget fails without partial success (default: 67108864)\n  --max-descriptor-bytes <value>  Maximum bytes charged for descriptor text retained across the layout: index entry digests, media types, platforms and annotations, accepted subject, config and layer digests and media types counted once per referencing manifest or index, the digest text findings retain for rejected descriptors, and the unknown media types findings quote from a document's own mediaType. Annotations are c\n[truncated — see `{tool} {cmd} --help`]"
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
