"""Async subprocess wrapper around the `jwt-hack` binary.

[sidecar-ok: tools/<name>/client.py is the stock pattern for a shell
tool wrapper (see tools/dalfox/, tools/nuclei/, tools/keyhound/).]

jwt-hack v2.6.0 (hahwul/jwt-hack) is a Rust CLI. We invoke
`jwt-hack scan <TOKEN> --json --skip-crack` to get a machine-readable
vulnerability sweep without the brute-force phase (which would block
the API worker). --skip-crack still returns algorithm-confusion, alg=none,
kid-header, JKU/X5U, embedded-JWK, crit-header, expiry and signature-
verification findings.
"""

from __future__ import annotations

import asyncio
import shutil

from tools.jwt_hack.parser import ScanResult, parse_scan_json
from tools.runner import tool_path


BINARY = "jwt-hack"
DEFAULT_TIMEOUT_SEC = 15


class JwtHackUnavailable(RuntimeError):
    """The jwt-hack binary is not installed on this worker."""


class JwtHackTimeout(RuntimeError):
    """jwt-hack did not return within the timeout."""


def available() -> bool:
    return shutil.which(BINARY, path=tool_path()) is not None


async def scan(
    token: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> ScanResult:
    """Run `jwt-hack scan <TOKEN> --json --skip-crack` and parse.

    Raises JwtHackUnavailable if the binary is missing, JwtHackTimeout
    on wall-clock timeout. Returns a ScanResult on any JSON-decodable
    output — including malformed-token outcomes (strict_decode_ok=false).
    """
    binary_path = shutil.which(BINARY, path=tool_path())
    if binary_path is None:
        raise JwtHackUnavailable(f"{BINARY} is not installed on the worker")

    proc = await asyncio.create_subprocess_exec(
        binary_path,
        "scan",
        token,
        "--json",
        "--skip-crack",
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
        raise JwtHackTimeout(
            f"jwt-hack scan timed out after {timeout}s"
        ) from err

    stdout = stdout_b.decode("utf-8", errors="replace")
    parsed = parse_scan_json(stdout)
    if parsed is None:
        return ScanResult(
            success=False,
            strict_decode_error=(
                f"jwt-hack returned no parseable JSON (exit={proc.returncode})"
            ),
            raw_stdout=stdout,
        )
    return parsed
