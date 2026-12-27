#!/usr/bin/env python3
"""Generate MCP tool wrappers for every rea and zword subcommand.

Parses `<tool> --help` + `<tool> <cmd> --help` and writes one .py file per
subcommand under `mcp/tools/_generated/<tool>/<slug>.py`. Each generated file
is a complete MCP tool whose `run()` shells out to the real binary at runtime.

Operator gates visibility via the capability catalog (ticket 11 Settings UI);
this generator ships every command enabled. Run:

    scripts/gen_capability_wrappers.py                  # regenerate all 396
    scripts/gen_capability_wrappers.py --only capabilities inspect  # subset

Re-run after any rea/zword release. Delta surfaces when the Settings UI
compares new generation vs the previous `last_benchmark_at` set.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
# reNgine's classes_in_modules reads mcp/tools/*.py only (no recurse, skips _*),
# so generated wrappers live at the top of mcp/tools/ with a name prefix.
GENERATED_DIR = PROJECT_ROOT / "mcp" / "tools"
GENERATED_MARKER = "# rengine-fork: generated capability wrapper — do not edit by hand"
MAX_DESC_LEN = 1800
SUBPROC_TIMEOUT = 10

# Subcommands that look like commands in --help but are not worth wrapping:
# - `completions` (shell completion emitter — not an agent action)
# - `mcp` (the tool's OWN MCP server; wrapping would nest MCP inside MCP)
# - `help` (prints help; LLM already has `description`)
SKIP_COMMANDS = frozenset({"completions", "mcp", "help"})

TEMPLATE = '''# rengine-fork: generated capability wrapper — do not edit by hand
"""Generated wrapper for `{tool} {cmd}`.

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

_TOOL_BIN = "{tool}"
_CMD = "{cmd}"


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
            "Additional flags to pass to `{tool} {cmd}`. See `description` "
            "for the full --help text. Each element is a single argv entry."
        ),
    )


class GeneratedTool(Tool):
    name = "{name}"
    title = "{title}"
    description = {description!r}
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
                summary=f"{{_TOOL_BIN}} is not installed on the server.",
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
                summary=f"{{_TOOL_BIN}} {{_CMD}} timed out.",
                caveats=("subprocess timeout — raise the timeout or narrow the call",),
            )

        return ToolResult(
            summary=f"{{_TOOL_BIN}} {{_CMD}} exited {{exit_code}}",
            data={{
                "exit_code": exit_code,
                "stdout": stdout.decode(errors="replace"),
                "stderr": stderr.decode(errors="replace"),
                "target": scope.target.name if scope and scope.target else args.target,
            }},
            caveats=() if exit_code == 0 else (f"non-zero exit {{exit_code}}",),
        )
'''


def tool_bin(tool: str) -> str:
    binary = shutil.which(tool)
    if not binary:
        msg = f"{tool} not found on PATH"
        raise RuntimeError(msg)
    return binary


def run_help(binary: str, args: list[str]) -> str:
    cp = subprocess.run(
        [binary, *args, "--help"],
        capture_output=True,
        text=True,
        timeout=SUBPROC_TIMEOUT,
        check=False,
    )
    return cp.stdout + cp.stderr


def enumerate_commands(binary: str) -> list[tuple[str, str]]:
    """Parse the main `--help` output into [(cmd, one_line_description)]."""
    help_text = run_help(binary, [])
    out: list[tuple[str, str]] = []
    in_commands = False
    for line in help_text.splitlines():
        stripped = line.strip().lower()
        if stripped in {"commands:", "available commands:"}:
            in_commands = True
            continue
        if not in_commands:
            continue
        if not line.strip():
            if out:
                break
            continue
        m = re.match(r"^\s{2,}([a-z0-9][\w-]*)(?:\s{2,}(.+))?$", line)
        if m:
            cmd = m.group(1)
            desc = (m.group(2) or "").strip()
            out.append((cmd, desc))
    return out


def slug(cmd: str) -> str:
    return cmd.replace("-", "_")


def write_tool_file(tool: str, cmd: str, one_line: str, full_help: str) -> Path:
    name = f"{tool}_{slug(cmd)}"
    title = f"{tool} {cmd}"
    description = one_line or f"Run `{tool} {cmd}`."
    if full_help.strip():
        trimmed = full_help.strip()
        if len(trimmed) > MAX_DESC_LEN:
            trimmed = trimmed[:MAX_DESC_LEN] + "\n[truncated — see `{tool} {cmd} --help`]"
        description = f"{description}\n\n--- {tool} {cmd} --help ---\n{trimmed}"
    # Flat layout: mcp/tools/<tool>_<slug>.py so reNgine's non-recursive
    # classes_in_modules picks each wrapper up without upstream changes.
    target_file = GENERATED_DIR / f"{tool}_{slug(cmd)}.py"
    target_file.write_text(
        TEMPLATE.format(
            tool=tool,
            cmd=cmd,
            name=name,
            title=title,
            description=description,
        ),
    )
    return target_file


def ensure_package(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    init = path / "__init__.py"
    if not init.exists():
        init.write_text('"""Generated MCP tool wrappers. Do not edit by hand."""\n')


def generate_for(tool: str, only: list[str] | None = None) -> list[Path]:
    binary = tool_bin(tool)
    commands = enumerate_commands(binary)
    written: list[Path] = []
    skipped: list[str] = []
    for cmd, one_line in commands:
        if only and cmd not in only:
            continue
        if cmd in SKIP_COMMANDS:
            skipped.append(cmd)
            continue
        full_help = run_help(binary, [cmd])
        written.append(write_tool_file(tool, cmd, one_line, full_help))
    if skipped and not only:
        print(f"{tool}: skipped {len(skipped)} by design: {skipped}")
    return written


def clean_generated(tool: str | None = None) -> int:
    """Remove previously-generated wrappers. Returns the count deleted."""
    count = 0
    pattern = f"{tool}_*.py" if tool else "*_*.py"
    for path in GENERATED_DIR.glob(pattern):
        if path.read_text(encoding="utf-8", errors="replace").startswith(GENERATED_MARKER):
            path.unlink()
            count += 1
    return count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--only", nargs="+", default=None, help="Only generate these subcommand names")
    parser.add_argument("--tools", nargs="+", default=["rea", "zword"], help="Which tools to generate for")
    parser.add_argument("--clean-first", action="store_true", help="Delete previous wrappers (matched by marker) before regenerating")
    args = parser.parse_args(argv)

    for tool in args.tools:
        if args.clean_first and not args.only:
            removed = clean_generated(tool)
            print(f"{tool}: cleaned {removed} previous wrappers")
        try:
            files = generate_for(tool, only=args.only)
        except RuntimeError as e:
            print(f"{tool}: SKIPPED ({e})", file=sys.stderr)
            continue
        print(f"{tool}: wrote {len(files)} wrappers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
