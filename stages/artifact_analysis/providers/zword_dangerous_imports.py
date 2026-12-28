"""Real `zword symbols --view imports` ArtifactProvider.

Scans the import table (ELF dynsym, PE imports, Mach-O undefined
symbols) for a curated shortlist of dangerous-function imports that
serve as RCE / overflow / weak-crypto sinks. Each hit emits a finding
whose `matched_at` encodes section + slot address so an operator can
pivot straight to `zword xrefs` / `decompile` on the caller.

Severity policy — read before you bump a row:

  **Honest severity floor**. An imported symbol is a BUILDING BLOCK,
  not a vulnerability. `system()` in the GOT does not mean the binary
  is exploitable; it means the binary CAN reach a command sink. A
  CRITICAL verdict requires reaching a sink with attacker-controlled
  data, which this provider cannot prove by itself.

  So the ceiling here is MEDIUM. Operators who confirm a chain
  (external input → import xref → sink) upgrade the finding manually
  during triage. This matches AGENTS.md rule #1 ("missing authorization
  in source ≠ exploitable vulnerability") applied to native binaries.

What this provider is for:
  - A fast triage filter: which binaries are even *capable* of command
    execution, memory corruption, dynamic loading, weak crypto.
  - An operator-facing checklist on the Binary detail page.
  - A chain starter — plug into `zword xrefs` + `decompile` to prove
    reachability.

What this provider is NOT for:
  - CRITICAL findings on its own.
  - Reachability claims ("this binary is vulnerable to RCE").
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

_ZWORD_TIMEOUT_S = float(os.environ.get("ZWORD_SYMBOLS_TIMEOUT_S", "60"))
_ZWORD_PAGE = int(os.environ.get("ZWORD_SYMBOLS_PAGE", "200"))
_ZWORD_MAX_PAGES = int(os.environ.get("ZWORD_SYMBOLS_MAX_PAGES", "20"))

_SUPPORTED_KINDS = frozenset(
    {
        ArtifactKind.ELF,
        ArtifactKind.PE,
        ArtifactKind.MACHO,
        ArtifactKind.MACHO_UNIVERSAL,
        # APKs ship JNI .so libraries inside, but the APK blob itself
        # isn't what zword symbols points at — the native lib is a
        # separate ingest event. Skip.
    }
)


# ---- the dangerous-import catalog -----------------------------------
# Tuple shape: (symbol_name, severity, cwe_ids, template_slug, reason)
#
# Keep this list honest: every entry here is a documented building
# block for memory corruption, command injection, weak crypto, process
# control, or privilege manipulation. A symbol not on this list is not
# "safe" — it's just not what we flag.
#
# PE imports include both the plain and Unicode variants; both forms
# go in so a `GetProcAddressA` and a `GetProcAddressW` both get caught.
# Matching is EXACT on symbol name — no prefix trickery. The Win32 "A"
# / "W" suffix is hand-rolled for the handful of symbols that matter.

_SEV_MEDIUM = "MEDIUM"
_SEV_LOW = "LOW"
_SEV_INFO = "INFO"


_IMPORT_CATALOG: tuple[tuple[str, str, tuple[str, ...], str, str], ...] = (
    # ---- Command execution sinks (MEDIUM — RCE floor if arg reachable) ----
    ("system", _SEV_MEDIUM, ("CWE-78", "CWE-676"), "cmd_exec_system",
     "command execution sink: calls /bin/sh -c on its argument"),
    ("popen", _SEV_MEDIUM, ("CWE-78", "CWE-676"), "cmd_exec_popen",
     "command execution sink: spawns a shell pipe"),
    ("execl", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execl",
     "command execution (execl family) sink"),
    ("execle", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execle",
     "command execution (execle) sink"),
    ("execlp", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execlp",
     "command execution (execlp) sink; PATH-resolved"),
    ("execv", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execv",
     "command execution (execv) sink"),
    ("execve", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execve",
     "command execution (execve) — privileged syscall when arg reachable"),
    ("execvp", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execvp",
     "command execution (execvp) sink; PATH-resolved"),
    ("execvpe", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_execvpe",
     "command execution (execvpe) sink; PATH + env-resolved"),
    ("WinExec", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_WinExec",
     "Win32 command execution sink"),
    ("ShellExecuteA", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_ShellExecuteA",
     "Win32 shell execution sink"),
    ("ShellExecuteW", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_ShellExecuteW",
     "Win32 shell execution sink (Unicode)"),
    ("ShellExecuteExA", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_ShellExecuteExA",
     "Win32 shell execution sink (extended)"),
    ("CreateProcessA", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_CreateProcessA",
     "Win32 process creation sink"),
    ("CreateProcessW", _SEV_MEDIUM, ("CWE-78",), "cmd_exec_CreateProcessW",
     "Win32 process creation sink (Unicode)"),

    # ---- Unsafe string ops (MEDIUM — overflow sinks) ----
    ("strcpy", _SEV_MEDIUM, ("CWE-120", "CWE-676"), "overflow_strcpy",
     "unbounded string copy: classic stack/heap overflow sink"),
    ("strcat", _SEV_MEDIUM, ("CWE-120", "CWE-676"), "overflow_strcat",
     "unbounded string concat: overflow sink"),
    ("sprintf", _SEV_MEDIUM, ("CWE-120", "CWE-134"), "overflow_sprintf",
     "format-string + overflow sink"),
    ("vsprintf", _SEV_MEDIUM, ("CWE-120", "CWE-134"), "overflow_vsprintf",
     "format-string + overflow sink (va_list)"),
    ("gets", _SEV_MEDIUM, ("CWE-120", "CWE-242"), "overflow_gets",
     "deprecated/removed from C11 — always a vulnerability if reachable"),

    # ---- Dynamic loading (LOW — process-control, chain starter) ----
    ("dlopen", _SEV_LOW, ("CWE-114", "CWE-426"), "dynload_dlopen",
     "runtime shared-object loader; PATH/RPATH hijack if arg reachable"),
    ("dlsym", _SEV_LOW, ("CWE-114",), "dynload_dlsym",
     "runtime symbol resolution"),
    ("LoadLibraryA", _SEV_LOW, ("CWE-427", "CWE-114"), "dynload_LoadLibraryA",
     "Win32 library loader: DLL hijack sink"),
    ("LoadLibraryW", _SEV_LOW, ("CWE-427", "CWE-114"), "dynload_LoadLibraryW",
     "Win32 library loader (Unicode): DLL hijack sink"),
    ("LoadLibraryExA", _SEV_LOW, ("CWE-427", "CWE-114"), "dynload_LoadLibraryExA",
     "Win32 library loader (extended): DLL hijack sink"),
    ("LoadLibraryExW", _SEV_LOW, ("CWE-427", "CWE-114"), "dynload_LoadLibraryExW",
     "Win32 library loader (extended Unicode): DLL hijack sink"),
    ("GetProcAddress", _SEV_LOW, ("CWE-114",), "dynload_GetProcAddress",
     "Win32 symbol lookup — pairs with LoadLibrary* for hijack chains"),

    # ---- Weak crypto / PRNG (LOW — crypto hygiene) ----
    ("MD5_Init", _SEV_LOW, ("CWE-327",), "weak_crypto_MD5",
     "MD5 digest in use; broken for authentication/integrity"),
    ("MD5_Update", _SEV_LOW, ("CWE-327",), "weak_crypto_MD5_Update",
     "MD5 digest (streaming) in use"),
    ("SHA1_Init", _SEV_LOW, ("CWE-327",), "weak_crypto_SHA1",
     "SHA-1 digest in use; deprecated for signatures"),
    ("SHA1_Update", _SEV_LOW, ("CWE-327",), "weak_crypto_SHA1_Update",
     "SHA-1 digest (streaming) in use"),
    ("DES_set_key", _SEV_LOW, ("CWE-327",), "weak_crypto_DES",
     "DES cipher in use; broken key size"),
    ("rand", _SEV_LOW, ("CWE-338",), "weak_prng_rand",
     "non-crypto PRNG; never use for security-sensitive values"),
    ("srand", _SEV_LOW, ("CWE-338",), "weak_prng_srand",
     "non-crypto PRNG seed"),
    ("random", _SEV_LOW, ("CWE-338",), "weak_prng_random",
     "non-crypto PRNG"),
    ("drand48", _SEV_LOW, ("CWE-338",), "weak_prng_drand48",
     "non-crypto PRNG; linear congruential"),

    # ---- Privilege / observability (INFO) ----
    ("setuid", _SEV_INFO, ("CWE-250",), "priv_setuid",
     "process can change effective user; worth a xref"),
    ("setgid", _SEV_INFO, ("CWE-250",), "priv_setgid",
     "process can change effective group; worth a xref"),
    ("chmod", _SEV_INFO, ("CWE-732",), "priv_chmod",
     "process modifies file permissions; worth a xref"),
    ("chown", _SEV_INFO, ("CWE-732",), "priv_chown",
     "process modifies file ownership; worth a xref"),
    ("ptrace", _SEV_INFO, ("CWE-1270",), "priv_ptrace",
     "process attaches debugger; anti-analysis or IPC abuse"),
)

_CATALOG_BY_NAME: dict[str, tuple[str, tuple[str, ...], str, str]] = {
    row[0]: (row[1], row[2], row[3], row[4]) for row in _IMPORT_CATALOG
}


@dataclass(frozen=True, slots=True)
class _ImportHit:
    name: str
    section: str | None
    slot_address: int | None
    entry_file_offset: int | None


async def _run_zword(*argv: str) -> tuple[int, bytes, bytes]:
    proc = await asyncio.create_subprocess_exec(
        "zword",
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(
        proc.communicate(), timeout=_ZWORD_TIMEOUT_S
    )
    return proc.returncode or 0, stdout, stderr


async def _import_blob(blob_path: str) -> str | None:
    try:
        rc, stdout, _ = await _run_zword("import", blob_path)
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return None
    if rc != 0:
        return None
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return None
    return payload.get("binary_id")


async def _page_imports(binary_id: str) -> tuple[_ImportHit, ...]:
    """Walk `zword symbols --view imports` until we've paged the whole
    import table OR hit the per-run cap."""
    hits: list[_ImportHit] = []
    offset = 0
    pages_read = 0
    while pages_read < _ZWORD_MAX_PAGES:
        try:
            rc, stdout, _ = await _run_zword(
                "symbols",
                binary_id,
                "--view",
                "imports",
                "--offset",
                str(offset),
                "--limit",
                str(_ZWORD_PAGE),
            )
        except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
            return tuple(hits)
        if rc != 0:
            return tuple(hits)
        try:
            payload = json.loads(stdout.decode(errors="replace"))
        except json.JSONDecodeError:
            return tuple(hits)
        for row in payload.get("symbols") or ():
            if not isinstance(row, dict):
                continue
            name = row.get("name") or ""
            if not name:
                continue
            slot_addr: int | None = None
            slot_section: str | None = None
            slots = row.get("slots") or ()
            if slots and isinstance(slots[0], dict):
                s0 = slots[0]
                a = s0.get("address")
                slot_addr = int(a) if isinstance(a, int) else None
                slot_section = s0.get("relocation_section")
            hits.append(
                _ImportHit(
                    name=name,
                    section=slot_section,
                    slot_address=slot_addr,
                    entry_file_offset=(
                        int(row["entry_file_offset"])
                        if isinstance(row.get("entry_file_offset"), int)
                        else None
                    ),
                )
            )
        next_offset = payload.get("next_offset")
        total = payload.get("total")
        pages_read += 1
        if not isinstance(next_offset, int):
            break
        if next_offset <= offset:
            break
        if isinstance(total, int) and next_offset >= total:
            break
        offset = next_offset
    return tuple(hits)


def _finding(sha256: str, hit: _ImportHit) -> ArtifactFinding | None:
    entry = _CATALOG_BY_NAME.get(hit.name)
    if entry is None:
        return None
    severity, cwe_ids, slug, reason = entry
    where = (
        f"zword://{sha256}/zword.dangerous_imports/{slug}"
        f"@{hit.section or '-'}:"
        f"{hex(hit.slot_address) if hit.slot_address is not None else '-'}"
    )
    evidence: dict[str, Any] = {
        "symbol": hit.name,
        "severity": severity,
        "cwe_ids": list(cwe_ids),
        "section": hit.section,
        "slot_address": hit.slot_address,
        "entry_file_offset": hit.entry_file_offset,
        "reason": reason,
        "pivot_hint": (
            f"zword xrefs {hit.name} → zword decompile <caller> to "
            "prove reachability from an external input"
        ),
    }
    return ArtifactFinding(
        template_id=f"zword.dangerous_imports.{slug}",
        severity=severity,
        matched_at=where,
        cwe_ids=cwe_ids,
        description=reason,
        evidence=evidence,
    )


class ZwordDangerousImportsProvider:
    """Real zword subprocess provider — ships findings per dangerous import."""

    capability_name: str = "zword.dangerous_imports"

    def supports(self, kind: ArtifactKind) -> bool:
        return kind in _SUPPORTED_KINDS

    async def _run_async(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        binary_id = await _import_blob(str(blob.path))
        if not binary_id:
            return []
        hits = await _page_imports(binary_id)
        findings: list[ArtifactFinding] = []
        for hit in hits:
            f = _finding(blob.sha256, hit)
            if f is not None:
                findings.append(f)
        return findings

    def run_sync(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                return asyncio.run_coroutine_threadsafe(
                    self._run_async(blob, scan_ctx), loop
                ).result(timeout=_ZWORD_TIMEOUT_S * _ZWORD_MAX_PAGES + 10)
        except RuntimeError:
            pass
        return asyncio.run(self._run_async(blob, scan_ctx))

    run = run_sync
