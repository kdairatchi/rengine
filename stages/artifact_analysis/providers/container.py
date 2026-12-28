"""Container-image scanner adapter. Implements ArtifactProvider.

Finding contract for the container's stdout — JSON array of objects
with keys template_id (str), severity (INFO|LOW|MEDIUM|HIGH|CRITICAL),
matched_at (str), and optional cwe_ids, cve_ids, description, evidence.

Docker invocation uses --rm --network=none --read-only --user 65534
and manifest-overridable memory/cpus caps. See examples/ for a sample
manifest and expected output.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import threading
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import ArtifactFinding, IngestedBlob

logger = logging.getLogger(__name__)

_VALID_SEVERITIES: frozenset[str] = frozenset(
    {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
)
_DEFAULT_TIMEOUT_S = 60.0
_DEFAULT_MEMORY = "512m"
_DEFAULT_CPUS = "1.0"
_MAX_FINDINGS_PER_RUN = 500


class ContainerManifestError(ValueError):
    """Raised when a manifest is shaped incorrectly. The marketplace
    row gets state=FAILED with this error's message when this is
    raised at startup."""


@dataclass(frozen=True, slots=True)
class ContainerManifest:
    """Parsed, validated manifest for a container-image scanner."""

    capability_name: str
    image: str
    argv_template: tuple[str, ...]
    supports_kinds: frozenset[str]
    timeout_s: float = _DEFAULT_TIMEOUT_S
    memory: str = _DEFAULT_MEMORY
    cpus: str = _DEFAULT_CPUS
    network: str = "none"
    run_as_user: str = "65534:65534"
    mount_path: str = "/input"
    read_only_root: bool = True
    extra_env: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    @classmethod
    def parse(cls, data: dict) -> "ContainerManifest":
        """Shape gate for the metadata_json blob on a DOCKER_IMAGE
        marketplace pack. Rejects malformed manifests with a specific
        message — operators see this when their pack lands as FAILED."""
        if not isinstance(data, dict):
            raise ContainerManifestError(
                "manifest must be an object, got " + type(data).__name__
            )

        cap = (data.get("capability_name") or "").strip()
        if not cap or "/" in cap or "\x00" in cap:
            raise ContainerManifestError(
                "manifest.capability_name must be a non-empty string with no '/' or null bytes"
            )

        image = (data.get("image") or "").strip()
        if not image or len(image) > 512:
            raise ContainerManifestError(
                "manifest.image must be a non-empty image reference under 512 chars"
            )

        argv = data.get("argv_template") or []
        if not isinstance(argv, list) or not all(
            isinstance(a, str) and a for a in argv
        ):
            raise ContainerManifestError(
                "manifest.argv_template must be a non-empty list of non-empty strings"
            )

        kinds = data.get("supports_kinds") or []
        if not isinstance(kinds, list) or not all(
            isinstance(k, str) and k for k in kinds
        ):
            raise ContainerManifestError(
                "manifest.supports_kinds must be a list of ArtifactKind values"
            )

        extra_env_raw = data.get("extra_env") or {}
        if not isinstance(extra_env_raw, dict):
            raise ContainerManifestError(
                "manifest.extra_env must be an object (key→value env vars)"
            )
        extra_env: list[tuple[str, str]] = []
        for k, v in extra_env_raw.items():
            if not isinstance(k, str) or not k or "=" in k:
                raise ContainerManifestError(
                    f"manifest.extra_env key '{k}' must be a non-empty string without '='"
                )
            if not isinstance(v, (str, int, float, bool)):
                raise ContainerManifestError(
                    f"manifest.extra_env['{k}'] must be a string/number/bool"
                )
            extra_env.append((k, str(v)))

        return cls(
            capability_name=cap,
            image=image,
            argv_template=tuple(argv),
            supports_kinds=frozenset(kinds),
            timeout_s=float(data.get("timeout_s", _DEFAULT_TIMEOUT_S)),
            memory=str(data.get("memory", _DEFAULT_MEMORY)),
            cpus=str(data.get("cpus", _DEFAULT_CPUS)),
            network=str(data.get("network", "none")),
            run_as_user=str(data.get("run_as_user", "65534:65534")),
            mount_path=str(data.get("mount_path", "/input")),
            read_only_root=bool(data.get("read_only_root", True)),
            extra_env=tuple(extra_env),
        )


def _coerce_severity(raw: object) -> str:
    """Clamp severity to the enum. Unknown → INFO (never fabricate)."""
    if isinstance(raw, str) and raw.upper() in _VALID_SEVERITIES:
        return raw.upper()
    return "INFO"


def _parse_findings(
    stdout: bytes, capability_name: str
) -> list[ArtifactFinding]:
    """Validate a container's stdout against the finding envelope.
    Malformed entries are skipped with a log warning — never raised.
    """
    try:
        raw = json.loads(stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        logger.warning(
            "container provider %s: stdout not valid JSON: %s",
            capability_name,
            exc,
        )
        return []
    if not isinstance(raw, list):
        logger.warning(
            "container provider %s: stdout must be a JSON array, got %s",
            capability_name,
            type(raw).__name__,
        )
        return []

    findings: list[ArtifactFinding] = []
    for entry in raw[:_MAX_FINDINGS_PER_RUN]:
        if not isinstance(entry, dict):
            continue
        template_id = entry.get("template_id")
        matched_at = entry.get("matched_at")
        if not isinstance(template_id, str) or not template_id.strip():
            continue
        if not isinstance(matched_at, str) or not matched_at.strip():
            continue
        cwe_raw = entry.get("cwe_ids") or ()
        cve_raw = entry.get("cve_ids") or ()
        if not isinstance(cwe_raw, list):
            cwe_raw = ()
        if not isinstance(cve_raw, list):
            cve_raw = ()
        evidence = entry.get("evidence")
        if not isinstance(evidence, dict):
            evidence = {}
        # Tag the finding with its source so operators can filter the
        # findings pipeline by container provider.
        evidence.setdefault("source_provider", capability_name)
        findings.append(
            ArtifactFinding(
                template_id=template_id.strip()[:120],
                severity=_coerce_severity(entry.get("severity")),
                matched_at=matched_at.strip()[:400],
                cwe_ids=tuple(
                    str(c)[:16] for c in cwe_raw if isinstance(c, str)
                ),
                cve_ids=tuple(
                    str(c)[:24] for c in cve_raw if isinstance(c, str)
                ),
                description=str(entry.get("description") or "")[:1000],
                evidence=evidence,
            )
        )
    return findings


class ContainerArtifactProvider:
    """One instance per installed DOCKER_IMAGE marketplace pack.
    Implements the ArtifactProvider Protocol — honors supports(),
    run(), capability_name exactly like the hardcoded + template
    providers."""

    def __init__(self, manifest: ContainerManifest):
        self._manifest = manifest
        self.capability_name = manifest.capability_name

    def supports(self, kind: ArtifactKind) -> bool:
        # ArtifactKind is a StrEnum; compare by value string so a
        # manifest can declare "elf" / "pe" without importing the enum.
        kind_value = getattr(kind, "value", str(kind))
        return kind_value in self._manifest.supports_kinds

    def _build_argv(self, blob_mount_path: str) -> list[str]:
        """Format argv_template, substituting {blob_path} with the
        mount path inside the container."""
        return [a.format(blob_path=blob_mount_path) for a in self._manifest.argv_template]

    @staticmethod
    def make_container_name(capability_name: str) -> str:
        """Predictable per-run name so `docker kill` + metrics
        sampling can target this exact run. Format:
            rengine-scan--<cap>--<short-uuid>
        """
        short = uuid.uuid4().hex[:8]
        safe_cap = capability_name.replace(".", "-")[:60]
        return f"rengine-scan--{safe_cap}--{short}"

    def _build_docker_cmd(
        self, host_blob_path: str, container_name: str
    ) -> list[str]:
        """Assemble the full docker-run argv with safety defaults."""
        m = self._manifest
        argv = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            f"--network={m.network}",
            f"--memory={m.memory}",
            f"--cpus={m.cpus}",
            f"--user={m.run_as_user}",
            "-v",
            f"{host_blob_path}:{m.mount_path}:ro",
        ]
        if m.read_only_root:
            argv.append("--read-only")
            argv.extend(["--tmpfs", "/tmp:size=64m"])
        for k, v in m.extra_env:
            argv.extend(["-e", f"{k}={v}"])
        argv.append(m.image)
        argv.extend(self._build_argv(m.mount_path))
        return argv

    async def _run_async(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        """Run the container scan with concurrent `docker stats`
        sampling. Metrics peaks are recorded on `self.last_peaks`
        for the caller to copy into ArtifactProviderRun."""
        self.last_peaks_cpu_pct: float = 0.0
        self.last_peaks_rss_bytes: int = 0
        self.last_container_name: str | None = None

        docker_bin = shutil.which("docker")
        if not docker_bin:
            logger.warning(
                "container provider %s: docker binary not on $PATH",
                self.capability_name,
            )
            return []
        name = self.make_container_name(self.capability_name)
        self.last_container_name = name
        argv = self._build_docker_cmd(str(blob.path), name)
        argv[0] = docker_bin

        # Lazy-import to avoid a hard dep for non-container runs.
        from shared.services.marketplace.container_metrics import (
            sample_until_done,
        )

        stop_event = asyncio.Event()
        scan_task = asyncio.create_task(
            self._run_subprocess(argv, self._manifest.timeout_s)
        )
        stats_task = asyncio.create_task(
            sample_until_done(name, stop_event)
        )

        try:
            exit_code, stdout, stderr = await scan_task
        finally:
            stop_event.set()
            try:
                peaks = await stats_task
            except Exception:  # noqa: BLE001
                peaks = None
        if peaks is not None:
            self.last_peaks_cpu_pct = peaks.cpu_pct_peak
            self.last_peaks_rss_bytes = peaks.rss_bytes_peak

        if exit_code is None:
            logger.warning(
                "container provider %s: timed out after %.1fs",
                self.capability_name,
                self._manifest.timeout_s,
            )
            return []
        if exit_code != 0:
            logger.warning(
                "container provider %s: exit=%d stderr_tail=%s",
                self.capability_name,
                exit_code,
                stderr[-400:].decode("utf-8", errors="replace"),
            )
            return []
        return _parse_findings(stdout, self.capability_name)

    async def _run_subprocess(
        self, argv: list[str], timeout_s: float
    ) -> tuple[int | None, bytes, bytes]:
        """Spawn the docker run and collect (exit_code, stdout, stderr).
        Returns exit_code=None on timeout."""
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=timeout_s
            )
        except (asyncio.TimeoutError, TimeoutError):
            return None, b"", b""
        except (OSError, FileNotFoundError) as exc:
            logger.warning(
                "container provider %s: subprocess failed: %s",
                self.capability_name,
                exc,
            )
            return -1, b"", b""
        return (
            proc.returncode if proc.returncode is not None else -1,
            stdout or b"",
            stderr or b"",
        )

    def run(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        """Sync entry. Must not deadlock when called from a thread that
        already owns a running event loop (e.g. a FastAPI async route
        that calls analyze_blob() without run_in_threadpool).

        Three cases:
          a) No loop in this thread           → asyncio.run()
          b) Loop in this thread, not running → asyncio.run()
          c) Loop in this thread, RUNNING     → spawn a worker thread
             and asyncio.run() inside it. That thread has no loop of
             its own, so asyncio.run() is safe there. Waiting on its
             future from here does NOT deadlock because we're not
             waiting on anything scheduled on our loop.
        """
        try:
            asyncio.get_running_loop()
            running = True
        except RuntimeError:
            running = False

        if not running:
            return asyncio.run(self._run_async(blob, scan_ctx))

        return _run_coro_in_worker_thread(
            self._run_async(blob, scan_ctx),
            timeout=self._manifest.timeout_s + 10,
            label=self.capability_name,
        )


def _run_coro_in_worker_thread(
    coro, *, timeout: float, label: str
) -> list[ArtifactFinding]:
    """Run `coro` inside a brand-new event loop on a dedicated worker
    thread. Safe to call from an async context — this thread's loop
    is not blocked.

    Returns [] on timeout or crash — never raises into analyze_blob's
    per-provider try/except; the dispatcher surfaces it as an error
    run instead.
    """
    done = threading.Event()
    box: dict[str, Any] = {"result": [], "exc": None}

    def _target():
        try:
            box["result"] = asyncio.run(coro)
        except BaseException as exc:  # noqa: BLE001
            box["exc"] = exc
        finally:
            done.set()

    t = threading.Thread(target=_target, daemon=True, name=f"ctr-{label}")
    t.start()
    done.wait(timeout=timeout)
    if not done.is_set():
        logger.warning(
            "container provider %s: thread-join timeout at %.1fs",
            label,
            timeout,
        )
        return []
    if box["exc"] is not None:
        logger.warning(
            "container provider %s: thread raised %s",
            label,
            type(box["exc"]).__name__,
        )
        return []
    return list(box["result"] or [])
