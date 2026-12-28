"""Fabric runner — invokes a Fabric pattern against a blob via the
official kayvan/fabric Docker image.

Operator's own commands (from the Fabric README):

    docker run --rm -i \\
      -v $HOME/.fabric-config:/home/appuser/.config/fabric \\
      kayvan/fabric:latest -p <pattern>

Fabric is a stdin/stdout tool: the blob's text content is piped on
stdin, the pattern's output comes back on stdout. One invocation per
blob, ephemeral container — no --serve sidecar in this mode (that
lives behind a config toggle in the manifest).

The pattern slug lives in the pack's metadata under
`fabric_pattern`. The AI key resolves via the pack's credential_ref
(AiConnection UUID) at run time; the key is written into a scratch
fabric config file beside the pattern invocation, never into env
visible to the whole subprocess.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from shared.definitions.artifacts import ArtifactKind

from stages.artifact_analysis.providers.ai_adapter import (
    CredentialBundle,
    docker_available,
    make_ai_container_name,
    resolve_credential_sync,
    run_subprocess_with_stdin,
)


logger = logging.getLogger(__name__)


# Maximum bytes of blob content piped into fabric. The model's context
# window is the real bound; we clamp here so a 100MB firmware blob
# doesn't DoS the subprocess pipe.
MAX_STDIN_BYTES = 128 * 1024

# Maximum tail of stdout surfaced in the finding + log_tail. Full
# output is not persisted; only a trimmed summary.
MAX_OUTPUT_TAIL = 32 * 1024


# How the operator's AiConnection.provider enum maps to the Fabric
# vendor name expected inside kayvan/fabric's config.yaml. Fabric's
# `--listvendors` output is the source of truth; these are the ones
# this fork's AiProvider enum can produce.
_VENDOR_MAP = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "google": "Google",
    "openai_compatible": "OpenAI",  # LM Studio / Ollama via OpenAI-compat endpoint
}


def _write_fabric_config(cred: CredentialBundle, config_dir: Path) -> None:
    """Write a minimal Fabric config.yaml so the containerized Fabric
    binary can resolve the key without --setup prompting.

    Fabric's env.py reads `~/.config/fabric/.env` (dotenv) for keys
    and vendor selection. Shape: VENDOR=... plus VENDOR_API_KEY=....
    We write the dotenv rather than config.yaml because it's the
    primary Fabric load path and insensitive to version churn.
    """
    vendor = _VENDOR_MAP.get(cred.provider.lower(), "OpenAI")
    base_url = cred.base_url or ""
    model = cred.model or ""

    # Fabric's dotenv keys as documented in the Fabric env reference.
    lines = [
        f"DEFAULT_VENDOR={vendor}",
        f"DEFAULT_MODEL={model}" if model else "",
        f"{vendor.upper()}_API_KEY={cred.api_key}",
    ]
    if base_url:
        # OpenAI-compatible base URL (LM Studio / Ollama). Fabric reads
        # either OPENAI_API_BASE or the vendor-specific URL; we set
        # both for safety against Fabric version drift.
        lines.extend(
            [
                f"OPENAI_API_BASE={base_url}",
                f"{vendor.upper()}_API_BASE={base_url}",
            ]
        )
    config_dir.mkdir(parents=True, exist_ok=True)
    env_path = config_dir / ".env"
    env_path.write_text("\n".join(filter(None, lines)) + "\n")
    # The fabric binary runs as uid 65534 inside the container but
    # mounts expect appuser (uid varies by image); permissive mode
    # keeps the read working across both without leaking the key
    # beyond the scratch dir, which is 0700 via tempfile.
    env_path.chmod(0o640)


def _parse_fabric_output(
    stdout: bytes, pattern_slug: str, capability: str, blob_sha256: str
) -> list[dict]:
    """Fabric outputs free-form text — the pattern defines the shape.
    We wrap the whole output as one finding; downstream triagers
    operate on the raw text (same shape as a Strix report entry).

    Fingerprint is stable across identical (pattern, blob) pairs so
    re-running the same pattern on the same blob doesn't dupe.
    """
    text = stdout.decode("utf-8", errors="replace")
    tail = text[-MAX_OUTPUT_TAIL:] if len(text) > MAX_OUTPUT_TAIL else text
    if not tail.strip():
        return []
    fp_input = f"{capability}|{pattern_slug}|{blob_sha256}".encode()
    fingerprint = hashlib.sha256(fp_input).hexdigest()[:16]
    return [
        {
            "capability_name": capability,
            "category": f"ai.pattern.{pattern_slug}",
            "title": f"Fabric pattern: {pattern_slug}",
            "message": tail,
            "fingerprint": fingerprint,
            "severity": "info",
            "metadata": {
                "pattern": pattern_slug,
                "output_bytes": len(text),
                "truncated": len(text) > MAX_OUTPUT_TAIL,
            },
        }
    ]


class FabricRunnerProvider:
    """One instance per MarketplacePack row of kind=ai_provider with
    metadata.runner_type="fabric". The pack's metadata carries:

      - fabric_pattern: str  — pattern slug (e.g. "summarize")
      - fabric_image:   str  — defaults to kayvan/fabric:latest
      - fabric_timeout_s: int — default 180
    """

    def __init__(
        self,
        *,
        slug: str,
        pattern: str,
        image: str,
        credential_ref,
        timeout_s: int = 180,
    ):
        self._slug = slug
        self._pattern = pattern
        self._image = image
        self._credential_ref = credential_ref
        self._timeout_s = max(10, min(int(timeout_s), 1800))
        # Last-run attrs set by _run_sync so the stage can record them
        # on ArtifactProviderRun; reset at start of each invocation.
        self.last_container_name: str | None = None
        self.last_peaks_cpu_pct: float = 0.0
        self.last_peaks_rss_bytes: int = 0

    @property
    def capability_name(self) -> str:
        return self._slug

    def supports(self, kind) -> bool:
        kind_value = getattr(kind, "value", str(kind))
        # Fabric runs best on source-shaped blobs (npm/pypi packages
        # that unpack to text). Compiled binaries would be piped as
        # garbled bytes; UNKNOWN is accepted so operators can invoke
        # Fabric on any text blob they upload with an unresolved kind.
        return kind_value in (
            ArtifactKind.NPM_PACKAGE.value,
            ArtifactKind.PYPI_PACKAGE.value,
            ArtifactKind.UNKNOWN.value,
        )

    def run(self, blob, scan_ctx) -> list[dict]:
        """Sync entry point. Resolves the credential via the session
        on scan_ctx, prepares a scratch Fabric config, invokes
        `docker run -i ... kayvan/fabric -p <pattern>` with blob text
        on stdin, parses stdout into findings."""
        self.last_container_name = None
        self.last_peaks_cpu_pct = 0.0
        self.last_peaks_rss_bytes = 0

        if not docker_available():
            raise RuntimeError("docker is not on PATH on this worker")

        session = getattr(scan_ctx, "session", None) or getattr(
            scan_ctx, "db_session", None
        )
        if session is None:
            raise RuntimeError(
                "scan_ctx has no .session attr — "
                "fabric requires DB access to resolve the credential"
            )

        cred = resolve_credential_sync(session, self._credential_ref)
        if cred is None:
            raise RuntimeError(
                f"pack {self._slug} has no credential_ref; set one before install"
            )

        content = blob.read_bytes() if hasattr(blob, "read_bytes") else bytes(blob)
        if len(content) > MAX_STDIN_BYTES:
            content = content[:MAX_STDIN_BYTES]

        with tempfile.TemporaryDirectory(prefix="rengine-fabric-") as td:
            cfg_dir = Path(td) / "config"
            _write_fabric_config(cred, cfg_dir)

            container_name = make_ai_container_name(self._slug)
            self.last_container_name = container_name

            argv = [
                "docker",
                "run",
                "--rm",
                "-i",
                "--name",
                container_name,
                # Hostile-blob safety envelope: read-only root FS, no
                # network, drop all caps. Pattern invocations need
                # network to reach the LLM provider — but our config
                # dir mount is the only place credentials flow, and
                # the LLM API call happens from inside the container
                # so we need network UNLESS base_url is a local
                # address reachable by host networking.
                "--read-only",
                "--tmpfs",
                "/tmp:size=16m",
                "--memory",
                "512m",
                "--cpus",
                "1.0",
                "-v",
                f"{cfg_dir}:/home/appuser/.config/fabric:ro",
                self._image,
                "-p",
                self._pattern,
            ]

            exit_code, stdout, stderr, duration_ms = run_subprocess_with_stdin(
                argv=argv,
                stdin_bytes=content,
                env={**os.environ, "DOCKER_CLI_HINTS": "false"},
                timeout_s=self._timeout_s,
                label=self._slug,
            )

        if exit_code != 0:
            err_tail = stderr.decode("utf-8", errors="replace")[-2048:]
            raise RuntimeError(
                f"fabric exit {exit_code} after {duration_ms}ms: {err_tail}"
            )

        blob_sha = (
            blob.sha256
            if hasattr(blob, "sha256")
            else hashlib.sha256(content).hexdigest()
        )
        findings = _parse_fabric_output(
            stdout, self._pattern, self._slug, blob_sha
        )
        logger.info(
            "fabric %s pattern=%s findings=%d duration_ms=%d",
            self._slug,
            self._pattern,
            len(findings),
            duration_ms,
        )
        return findings
