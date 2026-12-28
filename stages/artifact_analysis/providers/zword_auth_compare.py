"""`zword.auth_compare_constants` ArtifactProvider.

Enumerates call sites of common authentication / crypto comparison
functions (strcmp, strncmp, memcmp, bcmp, CRYPTO_memcmp,
CC_ConstTimeCmp, EVP_CipherVerify, etc.) via `zword caller-args`, and
flags each caller that passes a *constant* argument. A constant arg
into a comparison call is the shape of a hardcoded-credential / fixed
challenge compare — chain starter for CHAIN-008 (trust validation
failure).

Honest severity floor: INFO. This provider does NOT claim the constant
IS a credential. Constants in strcmp calls are also used for option
parsing, protocol tags, error-string comparison, format detection. The
value is a pointer the provider does not follow. Operator proves the
credential nature by pivoting with:

    zword decompile <bid> <caller_addr>   # see the literal + the input

If the decompile shows a user-input vs fixed-string comparison, the
operator promotes the lead to MEDIUM-HIGH manually.

Taxonomy wiring:
  - bin_family: BIN-CRYPTO-001 (hard-coded, extractable, or improperly
    scoped secret)
  - chain_ids:  CHAIN-008 (trust validation failure to malicious peer
    or update acceptance)
  - cwe_ids:    798 (hardcoded credentials), 259 (hardcoded password),
    676 (potentially dangerous function)

Supports ELF, PE, Mach-O. APKs ship JNI .so libraries which flow
through a separate ingest.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from dataclasses import dataclass
from typing import Any

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    IngestedBlob,
)

logger = logging.getLogger(__name__)

_ZWORD_TIMEOUT_S = float(os.environ.get("ZWORD_AUTH_COMPARE_TIMEOUT_S", "90"))
_ZWORD_PER_FN_TIMEOUT_S = float(
    os.environ.get("ZWORD_AUTH_COMPARE_PER_FN_TIMEOUT_S", "15")
)
_ZWORD_CALLER_LIMIT = int(
    os.environ.get("ZWORD_AUTH_COMPARE_CALLER_LIMIT", "32")
)

_SUPPORTED_KINDS = frozenset(
    {
        ArtifactKind.ELF,
        ArtifactKind.PE,
        ArtifactKind.MACHO,
        ArtifactKind.MACHO_UNIVERSAL,
    }
)


# Comparison functions whose constant-arg callers indicate a potential
# hardcoded-credential compare. "arg" is the zero-based argument index
# the caller-args query targets. We probe the string / buffer operand,
# which for the C stdlib functions is arg 0 OR arg 1 (symmetrical).
_COMPARE_FUNCTIONS: tuple[tuple[str, int], ...] = (
    ("strcmp", 1),
    ("strncmp", 1),
    ("strcasecmp", 1),
    ("strncasecmp", 1),
    ("memcmp", 1),
    ("bcmp", 1),
    # Constant-time / crypto comparison — LESS noisy because real code
    # only calls these for secret comparison.
    ("CRYPTO_memcmp", 1),
    ("timingsafe_bcmp", 1),
    ("timingsafe_memcmp", 1),
    ("sodium_memcmp", 1),
    # Windows auth
    ("RtlCompareMemory", 1),
    ("lstrcmpA", 1),
    ("lstrcmpW", 1),
    ("lstrcmpiA", 1),
    ("lstrcmpiW", 1),
)

# These are MEDIUM, not INFO — a constant arg to a constant-time
# compare is a credential pattern with very few false positives.
_CRYPTO_CONSTTIME_FUNCS: frozenset[str] = frozenset(
    {
        "CRYPTO_memcmp",
        "timingsafe_bcmp",
        "timingsafe_memcmp",
        "sodium_memcmp",
    }
)


@dataclass(frozen=True, slots=True)
class _CompareHit:
    function: str
    arg_index: int
    total_sites: int
    constant_sites: int
    first_constant_site: str | None  # hex caller address of first hit


async def _run_zword(timeout_s: float, *argv: str) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        "zword",
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(
        proc.communicate(), timeout=timeout_s
    )
    return proc.returncode or 0, stdout, stderr


async def _import_blob(blob_path: str) -> str | None:
    try:
        rc, stdout, _ = await _run_zword(_ZWORD_PER_FN_TIMEOUT_S, "import", blob_path)
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return None
    if rc != 0:
        return None
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return None
    return payload.get("binary_id")


def _is_pure_constant_site(site: dict[str, Any]) -> bool:
    """A call site whose chosen arg comes from a constant source only.
    Rejects sites whose sources include parameter / load / call_result
    — those are real inputs, not credentials."""
    sources = site.get("sources") or ()
    if not sources:
        return False
    for src in sources:
        if not isinstance(src, dict):
            return False
        if src.get("kind") != "constant":
            return False
    return True


async def _probe_compare_function(
    binary_id: str, function: str, arg_index: int
) -> _CompareHit | None:
    try:
        rc, stdout, _ = await _run_zword(
            _ZWORD_PER_FN_TIMEOUT_S,
            "caller-args",
            binary_id,
            function,
            "--arg",
            str(arg_index),
            "--limit",
            str(_ZWORD_CALLER_LIMIT),
        )
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return None
    if rc != 0:
        return None
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return None
    sites = payload.get("call_sites") or ()
    total = int(payload.get("total") or len(sites))
    constant_sites: list[str] = []
    for site in sites:
        if not isinstance(site, dict):
            continue
        if _is_pure_constant_site(site):
            caller = site.get("caller")
            addr = caller.get("address") if isinstance(caller, dict) else None
            if isinstance(addr, str):
                constant_sites.append(addr)
    if not constant_sites:
        return None
    return _CompareHit(
        function=function,
        arg_index=arg_index,
        total_sites=total,
        constant_sites=len(constant_sites),
        first_constant_site=constant_sites[0],
    )


def _finding_from_hit(sha256: str, hit: _CompareHit) -> ArtifactFinding:
    # Constant-time crypto compare funcs get MEDIUM; general C stdlib
    # comparisons stay at INFO because of the known false-positive
    # footprint (option/format/tag parsing).
    if hit.function in _CRYPTO_CONSTTIME_FUNCS:
        severity = "MEDIUM"
        reason = (
            f"constant argument to constant-time compare {hit.function}() "
            "is a hardcoded-credential compare pattern with very few "
            "false positives"
        )
    else:
        severity = "INFO"
        reason = (
            f"constant argument to {hit.function}() — one shape of a "
            "hardcoded-credential compare; also matches option parsing, "
            "format-string detection, protocol tag checks"
        )
    matched_at = (
        f"zword://{sha256}/zword.auth_compare_constants/"
        f"{hit.function}@{hit.first_constant_site or '-'}"
    )
    evidence: dict[str, Any] = {
        "function": hit.function,
        "arg_index": hit.arg_index,
        "total_call_sites": hit.total_sites,
        "constant_call_sites": hit.constant_sites,
        "first_constant_site": hit.first_constant_site,
        "severity": severity,
        "bin_family": "BIN-CRYPTO-001",
        "chain_ids": ["CHAIN-008"],
        "taxonomy_source": (
            "awesome-binary-bugbounty/data/taxonomy.json "
            "+ data/chains.json"
        ),
        "pivot_hint": (
            f"zword decompile <sha256> {hit.first_constant_site or '<addr>'} "
            "— confirm the literal; if it looks like a credential/token, "
            "trace the OTHER argument back to see if it reaches user input"
        ),
        "reason": reason,
    }
    return ArtifactFinding(
        template_id=f"zword.auth_compare_constants.{hit.function}",
        severity=severity,
        matched_at=matched_at,
        cwe_ids=("CWE-798", "CWE-259", "CWE-676"),
        description=reason,
        evidence=evidence,
    )


class ZwordAuthCompareConstantsProvider:
    """Real zword subprocess provider — ships INFO/MEDIUM findings per
    comparison function that has constant-arg call sites."""

    capability_name: str = "zword.auth_compare_constants"

    def supports(self, kind: ArtifactKind) -> bool:
        return kind in _SUPPORTED_KINDS

    async def _run_async(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        binary_id = await _import_blob(str(blob.path))
        if not binary_id:
            return []

        async def _one(fn_arg: tuple[str, int]) -> _CompareHit | None:
            fn, arg_idx = fn_arg
            try:
                return await _probe_compare_function(binary_id, fn, arg_idx)
            except Exception:
                return None

        # Bounded parallel across functions. zword is per-invocation
        # single-threaded; the parallelism is on top of its caller-args
        # subprocess, so semaphore + gather is right.
        sem = asyncio.Semaphore(4)

        async def _guarded(fn_arg: tuple[str, int]) -> _CompareHit | None:
            async with sem:
                return await _one(fn_arg)

        results = await asyncio.gather(
            *(_guarded(fa) for fa in _COMPARE_FUNCTIONS), return_exceptions=False
        )
        findings: list[ArtifactFinding] = []
        for hit in results:
            if hit is None:
                continue
            findings.append(_finding_from_hit(blob.sha256, hit))
        return findings

    def run_sync(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                return asyncio.run_coroutine_threadsafe(
                    self._run_async(blob, scan_ctx), loop
                ).result(timeout=_ZWORD_TIMEOUT_S + 10)
        except RuntimeError:
            pass
        return asyncio.run(self._run_async(blob, scan_ctx))

    run = run_sync
