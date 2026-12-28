"""Real `zword strings` ArtifactProvider.

Fills the gap called out on `/binary/{sha256}` planning: rea runs at
ingest already, zword did not — nothing was scanning binaries with the
zword CLI. This adds a surgical pass:

  1. `zword import <blob>`         → content-address the blob in zword's store
  2. `zword strings-build <id>`    → build the native string index
  3. three bounded `zword strings <id> --query ...` calls, each surfacing
     a high-signal class the raw-byte `StringsSecretsProvider` cannot
     locate by section/address: embedded URLs, embedded API-key literals,
     and private-key PEM headers.

zword gives us two things raw strings can't:
- SECTION (`.text`, `.rodata`, `.dynstr`) — tells an operator whether a
  hardcoded URL is compiled into code or sitting inert in data.
- virtual ADDRESS — lines up with `zword decompile` / `xref-to` for
  follow-up without a second scan.

The rest of the zword surface (sweep-prepare, cil, dex, dyld, …) is
intentionally out of scope here; this provider earns its slot by being
fast, deterministic, and hostile to false positives. Heavier zword
passes land as their own providers.

Graceful degrade: zword not on $PATH → logs and returns [], same shape
as `rea_release_exposure`. The stage keeps running.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    IngestedBlob,
)

logger = logging.getLogger(__name__)

# Per-subprocess timeout. Each of the three string queries is bounded.
# strings-build on a ~50MiB binary completes in <5s on a dev box, but
# sweep-prepare would blow this — this provider never calls sweep-prepare.
_ZWORD_TIMEOUT_S = float(os.environ.get("ZWORD_STRINGS_TIMEOUT_S", "60"))

# Max rows per query. zword returns 32 by default; we take a modest page
# and stop. This provider surfaces *presence* in a section, not a full
# inventory — that's what `zword strings` itself is for.
_QUERY_LIMIT = int(os.environ.get("ZWORD_STRINGS_QUERY_LIMIT", "32"))

_SUPPORTED_KINDS = frozenset(
    {
        ArtifactKind.ELF,
        ArtifactKind.PE,
        ArtifactKind.MACHO,
        ArtifactKind.MACHO_UNIVERSAL,
        ArtifactKind.APK,
        # UNKNOWN runs opportunistically — zword's own `import` refuses
        # what it cannot parse, so a dud returns rc != 0 and we skip.
        ArtifactKind.UNKNOWN,
    }
)


# ---- the three high-signal queries ---------------------------------
# Each entry: (query_literal, encoding, template_id_suffix, severity,
# cwe_ids, reason_line).
#
# query_literal is a substring, not a regex (zword's --query is literal
# + optional --ignore-case). Narrow substrings keep false positives low;
# the compensating filter runs after we get the row back.
_QUERIES: tuple[dict, ...] = (
    {
        "query": "http",
        "encoding": "ascii",
        "template_id": "zword.strings.embedded_url",
        "severity": "INFO",
        "cwe_ids": (),  # presence alone isn't CWE-material
        "reason": "embedded URL literal observed in a native image section",
        "post_filter_re": re.compile(r"\bhttps?://[^\s'\"\\<>]+", re.ASCII),
    },
    {
        "query": "BEGIN ",
        "encoding": "ascii",
        "template_id": "zword.strings.pem_block_header",
        "severity": "MEDIUM",
        "cwe_ids": ("CWE-321",),
        "reason": "PEM block header suggests a hardcoded private key or certificate",
        "post_filter_re": re.compile(
            r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED |)?"
            r"(PRIVATE KEY|CERTIFICATE)",
            re.ASCII,
        ),
    },
    {
        "query": "api_key",
        "encoding": "ascii",
        "template_id": "zword.strings.api_key_literal",
        "severity": "LOW",
        "cwe_ids": ("CWE-798",),
        "reason": "literal `api_key` adjacency — likely assignment, worth a xref",
        # Match either `api_key=...` or `"api_key": ...` shapes as the
        # row's text — post-filter keeps us honest.
        "post_filter_re": re.compile(
            r"\bapi[_-]?key\b\s*[:=]\s*[\"']?[A-Za-z0-9_\-+./=]{12,}",
            re.ASCII | re.IGNORECASE,
        ),
    },
)


@dataclass(frozen=True, slots=True)
class _StringHit:
    text: str
    section: str | None
    address: int | None
    file_offset: int | None
    encoding: str


async def _run_zword(*argv: str) -> tuple[int, bytes, bytes]:
    """Run zword as a subprocess. Returns (rc, stdout, stderr)."""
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
    """`zword import <path>` → returns the content-addressed binary_id,
    or None on any failure. Idempotent — zword skips re-import when the
    content already exists in its store."""
    try:
        rc, stdout, stderr = await _run_zword("import", blob_path)
    except FileNotFoundError:
        return None
    except (asyncio.TimeoutError, TimeoutError):
        logger.warning("zword import timed out on %s", blob_path)
        return None
    if rc != 0:
        logger.info(
            "zword import rc=%s stderr=%s", rc, stderr.decode(errors="replace")[:200]
        )
        return None
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return None
    return payload.get("binary_id")


async def _strings_build(binary_id: str) -> bool:
    """`zword strings-build <id>` → True when index is complete."""
    try:
        rc, stdout, _ = await _run_zword("strings-build", binary_id)
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return False
    if rc != 0:
        return False
    # strings-build emits NDJSON lines — the first one carries the status.
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            payload = json.loads(line.decode(errors="replace"))
        except json.JSONDecodeError:
            continue
        if payload.get("status") == "complete":
            return True
    return False


async def _query_strings(
    binary_id: str, *, query: str, encoding: str
) -> tuple[_StringHit, ...]:
    """`zword strings <id> --query ... --encoding ... --limit ...`"""
    try:
        rc, stdout, _ = await _run_zword(
            "strings",
            binary_id,
            "--query",
            query,
            "--encoding",
            encoding,
            "--limit",
            str(_QUERY_LIMIT),
        )
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return ()
    if rc != 0:
        return ()
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return ()
    hits: list[_StringHit] = []
    for row in payload.get("strings") or ():
        if not isinstance(row, dict):
            continue
        text = row.get("text") or ""
        if not text:
            continue
        hits.append(
            _StringHit(
                text=text,
                section=row.get("section") or row.get("segment"),
                address=(
                    int(row["address"])
                    if isinstance(row.get("address"), int)
                    else None
                ),
                file_offset=(
                    int(row["file_offset"])
                    if isinstance(row.get("file_offset"), int)
                    else None
                ),
                encoding=row.get("encoding") or encoding,
            )
        )
    return tuple(hits)


def _finding(sha256: str, hit: _StringHit, spec: dict) -> ArtifactFinding:
    where = (
        f"zword://{sha256}"
        f"/{spec['template_id']}"
        f"@{hit.section or '-'}:"
        f"{hex(hit.address) if hit.address is not None else '-'}"
    )
    evidence: dict[str, Any] = {
        "zword_query": spec["query"],
        "text": hit.text,
        "section": hit.section,
        "address": hit.address,
        "file_offset": hit.file_offset,
        "encoding": hit.encoding,
        "reason": spec["reason"],
    }
    return ArtifactFinding(
        template_id=spec["template_id"],
        severity=spec["severity"],
        matched_at=where,
        cwe_ids=tuple(spec["cwe_ids"]),
        description=spec["reason"],
        evidence=evidence,
    )


_REQUIRED_EXTRA_FIELDS = frozenset(
    {
        "query",
        "encoding",
        "template_id",
        "severity",
        "post_filter_re",
        "description",
    }
)
_MAX_EXTRA_QUERIES = 16


def _extra_specs_from_scan_ctx(scan_ctx: object) -> tuple[dict, ...]:
    """Pull `extra_queries` from ScanContext.per_tool_command_overrides.

    Scan context is attribute-accessed because the stage passes a
    SQLModel row OR a dict OR None. All three shapes are honored; an
    unexpected shape returns zero extras (hardcoded defaults still run).

    Each extra spec must carry {query, encoding, template_id, severity,
    post_filter_re (string → re.compile'd), description, [cwe_ids]}.
    A malformed spec is skipped with a log warning — never fails the
    whole run; operator misconfiguration cannot sink ingest.
    """
    if scan_ctx is None:
        return ()
    overrides_map = (
        getattr(scan_ctx, "per_tool_command_overrides", None)
        if not isinstance(scan_ctx, dict)
        else scan_ctx.get("per_tool_command_overrides")
    )
    if not isinstance(overrides_map, dict):
        return ()
    my_knobs = overrides_map.get("zword.strings_hygiene")
    if not isinstance(my_knobs, dict):
        return ()
    extras = my_knobs.get("extra_queries") or ()
    if not isinstance(extras, list):
        return ()
    specs: list[dict] = []
    for raw in extras[:_MAX_EXTRA_QUERIES]:
        if not isinstance(raw, dict):
            continue
        if not _REQUIRED_EXTRA_FIELDS.issubset(raw.keys()):
            logger.warning(
                "zword.strings_hygiene extra_queries entry missing keys: %s",
                sorted(_REQUIRED_EXTRA_FIELDS - raw.keys()),
            )
            continue
        try:
            compiled = re.compile(raw["post_filter_re"])
        except re.error as exc:
            logger.warning(
                "zword.strings_hygiene extra_queries bad regex %r: %s",
                raw.get("post_filter_re"),
                exc,
            )
            continue
        specs.append(
            {
                "query": str(raw["query"]),
                "encoding": str(raw["encoding"]),
                "template_id": str(raw["template_id"]),
                "severity": str(raw["severity"]).upper(),
                "post_filter_re": compiled,
                "description": str(raw["description"]),
                "cwe_ids": tuple(
                    str(c) for c in (raw.get("cwe_ids") or ())
                ),
            }
        )
    return tuple(specs)


class ZwordStringsHygieneProvider:
    """Real zword subprocess provider — ships findings per filtered string hit."""

    capability_name: str = "zword.strings_hygiene"

    def supports(self, kind: ArtifactKind) -> bool:
        return kind in _SUPPORTED_KINDS

    async def _run_async(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        binary_id = await _import_blob(str(blob.path))
        if not binary_id:
            return []
        if not await _strings_build(binary_id):
            return []
        findings: list[ArtifactFinding] = []

        # Specs run: hardcoded defaults + per-ScanContext extras.
        # An operator sets scan_ctx.per_tool_command_overrides to
        #   {"zword.strings_hygiene": {"extra_queries": [
        #       {"query": "AKIA", "encoding": "ascii",
        #        "template_id": "zword.strings.aws_access_key",
        #        "severity": "HIGH", "cwe_ids": ["CWE-798"],
        #        "post_filter_re": r"\bAKIA[0-9A-Z]{16}\b",
        #        "description": "AWS access-key id literal"}]}}
        # and the next scan picks them up with no code change.
        extra_specs = _extra_specs_from_scan_ctx(scan_ctx)
        for spec in (*_QUERIES, *extra_specs):
            hits = await _query_strings(
                binary_id, query=spec["query"], encoding=spec["encoding"]
            )
            pattern: re.Pattern = spec["post_filter_re"]
            for hit in hits:
                if not pattern.search(hit.text):
                    continue
                findings.append(_finding(blob.sha256, hit, spec))
        return findings

    def run_sync(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        """Sync entry — mirrors ReaReleaseExposureProvider.run_sync."""
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                return asyncio.run_coroutine_threadsafe(
                    self._run_async(blob, scan_ctx), loop
                ).result(timeout=_ZWORD_TIMEOUT_S * 4 + 10)
        except RuntimeError:
            pass
        return asyncio.run(self._run_async(blob, scan_ctx))

    run = run_sync
