"""Vulnhuntr runner — scans source archives with protectai/vulnhuntr.

Vulnhuntr is a Python static analyzer that drives an LLM to find
7 vulnerability classes in Python source (LFI / RCE / SSRF / AFO
/ SQLI / XSS / IDOR). It requires:

  - a *directory* of source to scan (not a tarball), passed via -r
  - a vendor API key via ANTHROPIC_API_KEY / OPENAI_API_KEY
  - a Python 3.10+ runtime with vulnhuntr installed

We containerize it so its runtime isn't tangled with the worker's
Python. There's no official image; the pack's `install_recipe`
does one `docker build` from the public git ref — same shape as
Vulnhuntr's own README. On run we pipe the AiConnection's key via
docker's env, mount the extracted source read-only at /src, and
parse stdout into findings.

Output shape: Vulnhuntr's print_readable writes one plaintext
block per `Response` record, separated by a 40-char `-` ruler.
Each block has labeled fields: scratchpad, analysis, poc,
confidence_score, vulnerability_types (list), context_code
(list). We treat one Response = one finding, keyed by
(capability, blob_sha256, vuln_types_sorted, truncated-analysis)
so re-running on the same blob doesn't dupe.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import shutil
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind

from stages.artifact_analysis.providers.ai_adapter import (
    CredentialBundle,
    docker_available,
    make_ai_container_name,
    resolve_credential_sync,
    run_subprocess_with_stdin,
)


logger = logging.getLogger(__name__)


# Vulnhuntr tends to walk the whole repo and fills the LLM context
# with as much code as fits. On a large repo without guardrails it
# will rack up USD charges fast. We enforce three pre-invoke budgets:
#
#   - max_files : total file-count cap (default conservative)
#   - max_loc   : total lines-of-code cap counted at extract time
#   - strict    : when true, require an explicit vulnhuntr_analyze
#                 subpath, following Vulnhuntr's own "Give specific
#                 files" tip in the project README
#   - min_conf  : post-parse confidence floor — Vulnhuntr's own
#                 Response.confidence_score (0-10) must be >= this
#                 for a finding to be emitted. Reduces LLM noise.
#
# All three can be relaxed per-pack via metadata. A budget breach
# does NOT raise — it logs and returns []; the pack moves on and
# the operator sees the reason in the install log.
_DEFAULT_TIMEOUT_S = 1800   # 30 min — a real Vulnhuntr run takes 2-10
_DEFAULT_MAX_FILES = 300
_DEFAULT_MAX_LOC = 15000
# Vulnhuntr scores every finding 0-10 on confidence_score; below ~6
# the LLM often emits speculation. Default floor keeps noise down
# but surfaces anything plausible.
_DEFAULT_MIN_CONFIDENCE = 6
_MAX_OUTPUT_TAIL = 32 * 1024
# .vulnhuntrignore convention — same shape as .gitignore (one glob
# per line, # comments, blank lines ignored). When present at the
# extracted source root, its globs are appended to exclude_globs
# so the project itself can declare false-positive paths.
_VULNHUNTRIGNORE_FILENAME = ".vulnhuntrignore"

# How we map Vulnhuntr's AiProvider enum to the fork's connection
# provider slug (strings match AiProvider's values already).
_PROVIDER_TO_LLM_FLAG = {
    "anthropic": "claude",
    "openai": "gpt",
    "openai_compatible": "gpt",
    # Operator-run Ollama lands here via openai_compatible+base_url
    # already, which vulnhuntr won't honor without a code path. If
    # we ever see provider=="ollama" directly (not an enum today)
    # we'd still pick vulnhuntr's "ollama" LLM flag.
    "ollama": "ollama",
}


def _env_key_for_provider(provider: str) -> str:
    """The env var Vulnhuntr's LLM client reads for the API key."""
    p = provider.lower()
    if p == "anthropic":
        return "ANTHROPIC_API_KEY"
    if p in ("openai", "openai_compatible"):
        return "OPENAI_API_KEY"
    if p == "ollama":
        # Ollama has no API key but we return a placeholder so the
        # caller can still key env on provider identity; the runner
        # drops empty values before invoking docker.
        return "OLLAMA_API_KEY"
    return ""


def _base_url_env_key(provider: str) -> str:
    """Vulnhuntr's LLM clients each honor a <VENDOR>_BASE_URL env
    var for custom endpoints (LM Studio, Ollama, corporate proxies).
    See protectai/vulnhuntr README's `docker run -e ANTHROPIC_BASE_URL=...`
    example. We set the env var only when the AiConnection row has
    a base_url set."""
    p = provider.lower()
    if p == "anthropic":
        return "ANTHROPIC_BASE_URL"
    if p in ("openai", "openai_compatible"):
        return "OPENAI_BASE_URL"
    if p == "ollama":
        return "OLLAMA_BASE_URL"
    return ""


# Record delimiter emitted by vulnhuntr.__main__.print_readable
# between attributes AND between records. 40 dashes exactly.
_RULER = "-" * 40


def _parse_vulnhuntr_output(
    stdout: str, *, capability: str, blob_sha256: str
) -> list[dict]:
    """Turn Vulnhuntr's plaintext dump into a list of findings.

    Vulnhuntr prints one Response per analysis as:

        scratchpad:
          <lines>
        ----------------------------------------
        analysis:
          <lines>
        ----------------------------------------
        poc:
          <lines>
        ----------------------------------------
        confidence_score:
          <int>
        ----------------------------------------
        vulnerability_types:
          - LFI
          - RCE
        ----------------------------------------
        context_code:
          - name='x' reason='...' code_line='...'
        ----------------------------------------
        <blank>

    Initial + several secondary reports can be concatenated with
    `Analyzing <py_file>` headers between them (`print(f"\\nAnalyzing {py_f}")`
    in __main__.py:381). We record per analysis — a single file gets
    one finding per Response; multi-file runs yield multiple.
    """
    findings: list[dict] = []
    current_file: str | None = None

    # Split on the `Analyzing <file>` boundary. Everything before the
    # first one is the empty prologue; everything after is one or
    # more Response records for that file.
    sections = re.split(
        r"(?m)^\s*(?:-{40}\s*\n)?Analyzing (\S+)\s*\n",
        stdout,
    )
    # re.split returns [prefix, cap1, body1, cap2, body2, ...]
    for i in range(1, len(sections), 2):
        current_file = sections[i].strip()
        body = sections[i + 1] if i + 1 < len(sections) else ""
        for rec in _split_response_records(body):
            fields = _parse_record_fields(rec)
            if not fields.get("analysis") and not fields.get("poc"):
                continue
            findings.append(
                _finding_from_fields(
                    fields,
                    file_hint=current_file,
                    capability=capability,
                    blob_sha256=blob_sha256,
                )
            )
    # If there was no `Analyzing` header (-a path, single file), parse
    # the whole body as one block.
    if not findings and stdout.strip():
        for rec in _split_response_records(stdout):
            fields = _parse_record_fields(rec)
            if not fields.get("analysis") and not fields.get("poc"):
                continue
            findings.append(
                _finding_from_fields(
                    fields,
                    file_hint=None,
                    capability=capability,
                    blob_sha256=blob_sha256,
                )
            )
    return findings


# A Response has 6 fields; a full record is 6 blocks separated by
# 40 dashes. We split by counting blocks per record so partial
# records get dropped rather than merged with the next one.
_RESPONSE_FIELDS = (
    "scratchpad",
    "analysis",
    "poc",
    "confidence_score",
    "vulnerability_types",
    "context_code",
)


def _split_response_records(body: str) -> list[list[str]]:
    """Group consecutive labeled blocks into whole Response records.
    Each returned record is the list of its labeled block strings,
    kept separate so _parse_record_fields can iterate directly
    without re-splitting on the ruler (which has already been
    consumed by the initial split here)."""
    blocks = [
        b.strip() for b in body.split(_RULER) if b.strip()
    ]
    records: list[list[str]] = []
    buf: list[str] = []
    for block in blocks:
        head = block.split(":", 1)[0].strip()
        if head == "scratchpad" and buf:
            # Start of a new record; flush the previous.
            records.append(buf)
            buf = [block]
        else:
            buf.append(block)
        if len(buf) == len(_RESPONSE_FIELDS) and head == _RESPONSE_FIELDS[-1]:
            records.append(buf)
            buf = []
    if buf:
        records.append(buf)
    return records


def _parse_record_fields(record) -> dict:
    """Pull each of the 6 Response fields out of one record.
    Accepts either a list[str] of labeled blocks (new shape from
    _split_response_records) or a legacy single string with rulers
    between blocks (for the no-header single-record path)."""
    fields: dict = {}
    if isinstance(record, str):
        blocks = [b.strip() for b in record.split(_RULER) if b.strip()]
    else:
        blocks = [b.strip() for b in record if b.strip()]
    for block in blocks:
        if ":" not in block:
            continue
        label, _, rest = block.partition(":")
        label = label.strip()
        if label not in _RESPONSE_FIELDS:
            continue
        # vulnhuntr indents value lines by 2 spaces; strip that.
        lines = [
            line[2:] if line.startswith("  ") else line
            for line in rest.splitlines()
        ]
        if label in ("vulnerability_types",):
            items = [
                ln.lstrip("- ").strip()
                for ln in lines
                if ln.strip().startswith("-")
            ]
            fields[label] = [i for i in items if i]
        elif label == "context_code":
            # Preserve the raw repr lines; downstream displays them
            # untouched because they already read as code context.
            items = [
                ln.lstrip("- ").strip()
                for ln in lines
                if ln.strip().startswith("-")
            ]
            fields[label] = items
        elif label == "confidence_score":
            raw = " ".join(ln.strip() for ln in lines).strip()
            try:
                fields[label] = int(raw)
            except ValueError:
                fields[label] = 0
        else:
            fields[label] = "\n".join(lines).strip()
    return fields


# vulnhuntr's confidence_score 0-10 → severity bucket. We keep the
# raw score in metadata so downstream triagers can override.
def _severity_from_score(score: int) -> str:
    if score >= 8:
        return "high"
    if score >= 5:
        return "medium"
    if score >= 3:
        return "low"
    return "info"


def _finding_from_fields(
    fields: dict,
    *,
    file_hint: str | None,
    capability: str,
    blob_sha256: str,
) -> dict:
    """Build the ArtifactFinding dict shape the stage expects."""
    vuln_types = sorted(fields.get("vulnerability_types") or [])
    score = int(fields.get("confidence_score") or 0)
    analysis = fields.get("analysis") or ""
    poc = fields.get("poc") or ""
    body_parts: list[str] = []
    if analysis:
        body_parts.append(f"analysis: {analysis}")
    if poc:
        body_parts.append(f"poc: {poc}")
    if fields.get("context_code"):
        body_parts.append(
            "context_code: " + " | ".join(fields["context_code"])
        )
    message = "\n\n".join(body_parts)[:_MAX_OUTPUT_TAIL]

    # Stable fingerprint: capability + blob + vuln-type set + an
    # analysis hash slice. Re-running same vulnhuntr on same blob
    # tends to produce stable-ish analysis text; the hash slice
    # tolerates small LLM wording drift by being coarse (first 64
    # chars only).
    fp_input = (
        f"{capability}|{blob_sha256}|{','.join(vuln_types)}|{analysis[:64]}"
    ).encode()
    fingerprint = hashlib.sha256(fp_input).hexdigest()[:16]

    title_bits = vuln_types or ["Unclassified"]
    title = f"Vulnhuntr: {', '.join(title_bits)}"
    if file_hint:
        title = f"{title} in {file_hint}"

    return {
        "capability_name": capability,
        "category": f"ai.vulnhuntr.{'_'.join(t.lower() for t in title_bits)}",
        "title": title[:200],
        "message": message,
        "fingerprint": fingerprint,
        "severity": _severity_from_score(score),
        "metadata": {
            "runner": "vulnhuntr",
            "vulnerability_types": vuln_types,
            "confidence_score": score,
            "file_hint": file_hint,
            "has_poc": bool(poc),
        },
    }


def _extract_source_to_dir(blob_path: Path, dest: Path, max_files: int) -> int:
    """Extract a tarball / zip blob into `dest`, enforcing a file
    count cap. Returns the number of files extracted.

    Pure tar/zip — NPM_PACKAGE and PYPI_PACKAGE blobs are both.
    If the blob is already a directory (test / dev-time), we don't
    extract — we just count.
    """
    if blob_path.is_dir():
        count = 0
        for _ in blob_path.rglob("*"):
            count += 1
            if count > max_files:
                raise RuntimeError(
                    f"source tree exceeds max_files={max_files}"
                )
        shutil.copytree(blob_path, dest, dirs_exist_ok=True)
        return count

    extracted = 0
    name = blob_path.name.lower()
    # Safety: cap each file to a sane size + reject absolute / parent
    # traversal entries. Vulnhuntr source archives shouldn't contain
    # either in practice, but we're extracting untrusted blobs.
    if name.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(blob_path, "r:*") as tar:
            for member in tar:
                extracted += 1
                if extracted > max_files:
                    raise RuntimeError(
                        f"archive has over max_files={max_files} entries"
                    )
                if (
                    member.name.startswith("/")
                    or ".." in Path(member.name).parts
                ):
                    continue
                if member.isreg() or member.isdir():
                    # tarfile 3.14+ needs `filter=` for the new safety API
                    tar.extract(member, dest, filter="data")
    elif name.endswith(".zip") or zipfile.is_zipfile(blob_path):
        with zipfile.ZipFile(blob_path) as zf:
            for info in zf.infolist():
                extracted += 1
                if extracted > max_files:
                    raise RuntimeError(
                        f"archive has over max_files={max_files} entries"
                    )
                if (
                    info.filename.startswith("/")
                    or ".." in Path(info.filename).parts
                ):
                    continue
                zf.extract(info, dest)
    else:
        raise RuntimeError(
            f"blob {blob_path.name} is not a tar/zip archive"
        )
    return extracted


def _count_python_loc(root: Path) -> int:
    """Total non-blank lines of .py files under `root`. Used as a
    cost proxy — Vulnhuntr feeds code into the LLM context, so LoC
    roughly tracks spend."""
    total = 0
    for py in root.rglob("*.py"):
        try:
            total += sum(
                1 for line in py.read_text(encoding="utf-8", errors="replace").splitlines()
                if line.strip()
            )
        except OSError:
            continue
    return total


# Sensible exclusions for a typical Python repo — tests, vendored
# dependencies, VCS metadata, generated artifacts, migrations,
# cached bytecode. These exist so a bare manifest with no globs
# still skips the obvious cost sinks. Operators can override by
# setting vulnhuntr_exclude_globs explicitly (even to []).
_DEFAULT_EXCLUDE_GLOBS: tuple[str, ...] = (
    # Tests — match at the top level AND when nested; Path.match
    # treats `**/tests/**` and `tests/**` as distinct cases.
    "**/test_*.py",
    "**/*_test.py",
    "tests/**",
    "**/tests/**",
    "test/**",
    "**/test/**",
    # Virtualenvs + dependency caches.
    ".venv/**",
    "**/.venv/**",
    "venv/**",
    "**/venv/**",
    "node_modules/**",
    "**/node_modules/**",
    "**/__pycache__/**",
    # VCS + build artifacts.
    ".git/**",
    "**/.git/**",
    "build/**",
    "**/build/**",
    "dist/**",
    "**/dist/**",
    "**/*.egg-info/**",
    # Generated / non-authored Python.
    "migrations/**",
    "**/migrations/**",
    "alembic/versions/**",
    "**/alembic/versions/**",
    "vendor/**",
    "**/vendor/**",
    "third_party/**",
    "**/third_party/**",
    "**/*_pb2.py",
    "**/*_pb2_grpc.py",
)


def _apply_include_exclude_filters(
    root: Path,
    *,
    include_globs: tuple[str, ...] | None,
    exclude_globs: tuple[str, ...],
) -> tuple[int, int]:
    """Walk the extracted tree and remove every .py file that fails
    the include/exclude filter. Non-.py files are left alone —
    Vulnhuntr skips them anyway. Returns (kept, removed) counts so
    the caller can log / surface what was dropped.

    include_globs:
      - None or ()  → every .py file is a candidate
      - a tuple    → only files matching AT LEAST ONE include are kept

    exclude_globs:
      - a .py file is dropped if it matches ANY exclude glob
      - exclude always wins over include

    Glob syntax is `PurePath.match` — supports `*`, `**`, `?`, `[set]`.
    """
    kept = 0
    removed = 0
    for py in sorted(root.rglob("*.py")):
        rel = py.relative_to(root)
        if _matches_any_glob(rel, exclude_globs):
            try:
                py.unlink()
            except OSError:
                pass
            removed += 1
            continue
        if include_globs:
            if not _matches_any_glob(rel, include_globs):
                try:
                    py.unlink()
                except OSError:
                    pass
                removed += 1
                continue
        kept += 1
    return kept, removed


def _read_vulnhuntrignore(root: Path) -> tuple[str, ...]:
    """Read a .vulnhuntrignore at the source root if present.
    Same format as .gitignore / .semgrepignore: one glob per line,
    `#` comments and blank lines skipped. Returns empty tuple when
    no file exists or it can't be read."""
    ignore_file = root / _VULNHUNTRIGNORE_FILENAME
    if not ignore_file.is_file():
        return ()
    try:
        raw = ignore_file.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        logger.warning("vulnhuntr: could not read .vulnhuntrignore: %s", exc)
        return ()
    patterns: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        patterns.append(s)
    return tuple(patterns)


def _matches_any_glob(path: Path, globs: tuple[str, ...]) -> bool:
    """True if `path` matches any of `globs`. Uses Python 3.13+
    `PurePath.full_match`, which (unlike the older `Path.match`)
    treats `**` as a recursive wildcard against the full path — so
    `venv/**` matches `venv/lib/pkg.py` as operators expect."""
    if not globs:
        return False
    from pathlib import PurePath
    pp = PurePath(path.as_posix())
    for g in globs:
        try:
            if pp.full_match(g):
                return True
        except ValueError:
            # Malformed glob — operator error, log once and skip.
            logger.warning("vulnhuntr: invalid glob %r — ignored", g)
            continue
    return False


class VulnhuntrRunnerProvider:
    """One instance per MarketplacePack row of kind=ai_provider with
    metadata.runner_type="vulnhuntr". Pack metadata layout:

      - vulnhuntr_image:   str — defaults to rengine-vulnhuntr:latest
      - vulnhuntr_analyze: str | None — optional -a <path> subpath
      - vulnhuntr_timeout_s: int — default 1800 (30 min)
      - vulnhuntr_max_files: int — default 300 (cost ceiling)
      - vulnhuntr_max_loc: int — default 15000 (cost ceiling)
      - vulnhuntr_strict_entry_points: bool — default False;
        when true, refuses to run without a specific
        vulnhuntr_analyze subpath (follows Vulnhuntr README's own
        recommendation for cost-controlled scans)
    """

    def __init__(
        self,
        *,
        slug: str,
        image: str,
        credential_ref,
        analyze: str | None = None,
        timeout_s: int = _DEFAULT_TIMEOUT_S,
        max_files: int = _DEFAULT_MAX_FILES,
        max_loc: int = _DEFAULT_MAX_LOC,
        strict_entry_points: bool = False,
        include_globs: tuple[str, ...] | None = None,
        exclude_globs: tuple[str, ...] | None = None,
        min_confidence: int = _DEFAULT_MIN_CONFIDENCE,
    ):
        self._slug = slug
        self._image = image
        self._credential_ref = credential_ref
        self._analyze = analyze
        self._timeout_s = max(60, min(int(timeout_s), 7200))
        self._max_files = max(10, min(int(max_files), 50000))
        self._max_loc = max(100, min(int(max_loc), 1_000_000))
        self._strict_entry_points = bool(strict_entry_points)
        self._include_globs = tuple(include_globs) if include_globs else None
        # `exclude_globs=None` → use safe defaults; `exclude_globs=()` →
        # operator explicitly cleared them (e.g. to scan everything).
        self._exclude_globs: tuple[str, ...] = (
            _DEFAULT_EXCLUDE_GLOBS if exclude_globs is None
            else tuple(exclude_globs)
        )
        # Confidence floor is on Vulnhuntr's 0-10 scale; clamp into
        # that range so an operator can't disable the filter by
        # passing 0 (treat 0 as "no filter") or out-of-range values.
        try:
            mc = int(min_confidence)
        except (TypeError, ValueError):
            mc = _DEFAULT_MIN_CONFIDENCE
        self._min_confidence = max(0, min(mc, 10))
        self.last_container_name: str | None = None
        self.last_peaks_cpu_pct: float = 0.0
        self.last_peaks_rss_bytes: int = 0

    @property
    def capability_name(self) -> str:
        return self._slug

    def supports(self, kind) -> bool:
        kind_value = getattr(kind, "value", str(kind))
        # Vulnhuntr wants a directory of Python source. NPM/PYPI
        # tarballs qualify after extract; UNKNOWN accepted so
        # operators can force a run on an ad-hoc source blob they
        # upload with no detected kind.
        return kind_value in (
            ArtifactKind.NPM_PACKAGE.value,
            ArtifactKind.PYPI_PACKAGE.value,
            ArtifactKind.UNKNOWN.value,
        )

    def run(self, blob, scan_ctx) -> list[dict]:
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
                "vulnhuntr requires DB access to resolve the credential"
            )
        cred = resolve_credential_sync(session, self._credential_ref)
        if cred is None:
            raise RuntimeError(
                f"pack {self._slug} has no credential_ref; set one before install"
            )
        llm_flag = _PROVIDER_TO_LLM_FLAG.get(cred.provider.lower())
        if llm_flag is None:
            raise RuntimeError(
                f"vulnhuntr: unsupported provider {cred.provider!r}"
            )
        env_key = _env_key_for_provider(cred.provider)
        if not env_key:
            raise RuntimeError(
                f"vulnhuntr: no env var for provider {cred.provider!r}"
            )

        # strict_entry_points: Vulnhuntr's README explicitly recommends
        # scanning specific entry-point files rather than whole repos
        # to control LLM spend. When the pack is in strict mode we
        # honor that — no -a path, no run.
        if self._strict_entry_points and not self._analyze:
            logger.info(
                "vulnhuntr %s: strict mode but no vulnhuntr_analyze set — skipped",
                self._slug,
            )
            return []

        blob_path = Path(blob.path) if hasattr(blob, "path") else Path(blob)

        with tempfile.TemporaryDirectory(prefix="rengine-vulnhuntr-") as td:
            src_dir = Path(td) / "src"
            src_dir.mkdir()
            try:
                _extract_source_to_dir(
                    blob_path, src_dir, max_files=self._max_files
                )
            except RuntimeError as exc:
                logger.info(
                    "vulnhuntr %s: skipping blob %s — %s",
                    self._slug,
                    blob_path.name,
                    exc,
                )
                return []

            # .vulnhuntrignore convention — if the project ships one
            # at the source root, its globs are appended to the
            # exclude list. Project-authored exclusions trump
            # pack-level defaults for false-positive-prone files.
            project_globs = _read_vulnhuntrignore(src_dir)
            effective_excludes = self._exclude_globs + project_globs
            if project_globs:
                logger.info(
                    "vulnhuntr %s: picked up %d .vulnhuntrignore patterns",
                    self._slug,
                    len(project_globs),
                )

            # Apply include/exclude globs to the extracted tree.
            # Files that fail the filter are deleted on disk, so
            # Vulnhuntr's own walker never sees them. This happens
            # BEFORE the LoC count so the budget reflects what will
            # actually be scanned, not what was in the tarball.
            kept, removed = _apply_include_exclude_filters(
                src_dir,
                include_globs=self._include_globs,
                exclude_globs=effective_excludes,
            )
            logger.info(
                "vulnhuntr %s: filter kept %d, removed %d py files",
                self._slug,
                kept,
                removed,
            )
            if kept == 0:
                logger.info(
                    "vulnhuntr %s: no python files survived filter — skipped",
                    self._slug,
                )
                return []

            # LoC budget — the honest cost proxy. Counted from the
            # extracted source AFTER filtering, before any LLM call.
            # Vulnhuntr feeds as much code as fits into the context
            # window, so LoC bounds dollar spend tighter than file
            # count alone.
            loc = _count_python_loc(src_dir)
            if loc > self._max_loc:
                logger.warning(
                    "vulnhuntr %s: %d LoC > max_loc=%d — skipping blob %s. "
                    "Raise metadata.vulnhuntr_max_loc or set "
                    "vulnhuntr_analyze to a subpath.",
                    self._slug,
                    loc,
                    self._max_loc,
                    blob_path.name,
                )
                return []

            container_name = make_ai_container_name(self._slug)
            self.last_container_name = container_name

            argv = [
                "docker",
                "run",
                "--rm",
                "-i",
                "--name",
                container_name,
                "--read-only",
                "--tmpfs",
                "/tmp:size=64m",
                "--memory",
                "2g",
                "--cpus",
                "2.0",
                "-e",
                f"{env_key}={cred.api_key}",
            ]
            # Custom endpoint support — OpenAI-compat (LM Studio),
            # self-hosted Anthropic proxies, Ollama.
            base_env = _base_url_env_key(cred.provider)
            if cred.base_url and base_env:
                argv.extend(["-e", f"{base_env}={cred.base_url}"])
            # Ollama also wants OLLAMA_MODEL — vulnhuntr reads it to
            # pick a specific model via the generate endpoint.
            if cred.provider.lower() == "ollama" and cred.model:
                argv.extend(["-e", f"OLLAMA_MODEL={cred.model}"])
            argv.extend(
                [
                    "-v",
                    f"{src_dir}:/src:ro",
                    self._image,
                    "-r",
                    "/src",
                    "-l",
                    llm_flag,
                ]
            )
            if self._analyze:
                # Guard against caller-supplied path-traversal; the
                # pack's own metadata is operator-controlled but we
                # still never accept absolute or `..` paths.
                sub = self._analyze.lstrip("/").replace("..", "")
                argv.extend(["-a", f"/src/{sub}"])

            exit_code, stdout, stderr, duration_ms = run_subprocess_with_stdin(
                argv=argv,
                stdin_bytes=b"",
                env={**os.environ, "DOCKER_CLI_HINTS": "false"},
                timeout_s=self._timeout_s,
                label=self._slug,
            )

        if exit_code not in (0, 124):
            err_tail = stderr.decode("utf-8", errors="replace")[-2048:]
            raise RuntimeError(
                f"vulnhuntr exit {exit_code} after {duration_ms}ms: {err_tail}"
            )

        # Exit 124 is our own timeout — vulnhuntr often emits the
        # first few Response records before getting killed, so we
        # still try to parse whatever it printed.
        stdout_text = stdout.decode("utf-8", errors="replace")
        blob_sha = (
            blob.sha256
            if hasattr(blob, "sha256")
            else hashlib.sha256(blob_path.read_bytes()).hexdigest()
        )
        findings = _parse_vulnhuntr_output(
            stdout_text, capability=self._slug, blob_sha256=blob_sha
        )
        # Confidence floor — drop Vulnhuntr speculation that the
        # LLM scored below the operator's threshold. The score is
        # already in the finding's metadata from the parser.
        if self._min_confidence > 0:
            before = len(findings)
            findings = [
                f for f in findings
                if int(f.get("metadata", {}).get("confidence_score", 0))
                >= self._min_confidence
            ]
            dropped = before - len(findings)
            if dropped:
                logger.info(
                    "vulnhuntr %s: dropped %d findings below min_confidence=%d",
                    self._slug,
                    dropped,
                    self._min_confidence,
                )
        logger.info(
            "vulnhuntr %s findings=%d exit=%d duration_ms=%d",
            self._slug,
            len(findings),
            exit_code,
            duration_ms,
        )
        return findings
