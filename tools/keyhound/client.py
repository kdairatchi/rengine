"""Async subprocess wrapper around the `keyhound` binary.

[sidecar-ok: tools/<name>/client.py is the stock pattern for a shell
tool wrapper (see tools/dalfox/, tools/nuclei/). No new base class, no
new dispatcher — the Secret validate endpoint imports validate_secret()
directly.]

keyhound v2.0.0 (hahwul/keyhound) is a Go CLI with 178 secret patterns
and 169 live validators. We invoke the `validate` subcommand with
--format json and parse the trailing payload via parser.parse_validate_json.
"""

from __future__ import annotations

import asyncio
import shutil

from tools.keyhound.parser import ValidateResult, parse_validate_json
from tools.runner import tool_path


BINARY = "keyhound"
DEFAULT_TIMEOUT_SEC = 20


class KeyhoundUnavailable(RuntimeError):
    """The keyhound binary is not installed on this worker."""


class KeyhoundTimeout(RuntimeError):
    """keyhound did not return within the timeout."""


def available() -> bool:
    return shutil.which(BINARY, path=tool_path()) is not None


async def validate(
    keyhound_type: str,
    value: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> ValidateResult:
    """Run `keyhound validate <type> <value> --format json` and parse.

    Raises KeyhoundUnavailable if the binary is missing, KeyhoundTimeout
    on wall-clock timeout. Returns a ValidateResult on any JSON-decodable
    response — including valid=False. Callers decide what state to write.
    """
    binary_path = shutil.which(BINARY, path=tool_path())
    if binary_path is None:
        raise KeyhoundUnavailable(f"{BINARY} is not installed on the worker")

    proc = await asyncio.create_subprocess_exec(
        binary_path,
        "validate",
        keyhound_type,
        value,
        "--format",
        "json",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout_b, _stderr_b = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except asyncio.TimeoutError as err:
        proc.kill()
        await proc.wait()
        raise KeyhoundTimeout(
            f"keyhound validate {keyhound_type} timed out after {timeout}s"
        ) from err

    stdout = stdout_b.decode("utf-8", errors="replace")
    parsed = parse_validate_json(stdout)
    if parsed is None:
        # Fall back to a definitively-unvalidated result so the state
        # machine can tell this apart from a live-known-invalid key.
        return ValidateResult(
            valid=False,
            details=f"keyhound returned no parseable JSON (exit={proc.returncode})",
            raw_stdout=stdout,
        )
    return parsed
