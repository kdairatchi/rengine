"""Template-driven artifact scanning — "nuclei for binaries" shape.

A **template** is a JSON file declaring: an id, info block (severity +
taxonomy wiring), supported kinds, a pipeline of zword pipeline steps,
and a list of matchers that promote pipeline output to findings.

Design goals:
  - **Operator-authorable.** Add a new check by dropping a JSON file in
    `stages/artifact_analysis/templates/` and the next startup picks
    it up. No Python required for common patterns.
  - **FP-resistant.** Matchers compose from narrow primitives
    (`symbol_name_in`, `string_regex`, `caller_constant_arg`). Each
    primitive has a documented false-positive profile — compound
    matchers stack their gates, they don't skip them.
  - **Reuse subprocess plumbing.** Templates use the same zword
    subprocess chain the hardcoded providers use; no parallel path.
  - **Degrade gracefully.** Missing templates dir / malformed JSON /
    missing zword — zero findings, never raises.

Schema (one template = one JSON file):

    {
      "id": "zword.danger.strcpy",
      "info": {
        "name": "Unbounded string copy sink",
        "severity": "MEDIUM",
        "bin_family": "BIN-MEM-001",
        "cwe_ids": ["CWE-120", "CWE-676"],
        "chain_ids": ["CHAIN-002"]
      },
      "supports_kinds": ["elf", "pe", "macho", "macho_universal"],
      "pipeline": [
        {"op": "import"},
        {"op": "symbols", "view": "imports", "page_limit": 20}
      ],
      "matchers": [
        {
          "type": "symbol_name_in",
          "names": ["strcpy", "strcat", "gets"],
          "emit_per_match": true,
          "reason": "unbounded string op — overflow sink if arg reachable"
        }
      ]
    }

The engine runs the `pipeline` once per blob (results are reused
across matchers), then each matcher consumes the pipeline state and
emits 0..N findings. A template without a matcher is a no-op (useful
for pipeline-only data collection — operator-visible only).

Honesty gates:
  - Severity in info is the MAX a template can emit. A matcher can
    override DOWNWARD only (`severity_override: "LOW"`), never upward.
  - Chain promotion stays with ChainResolver — templates never emit
    chain-level findings themselves.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    IngestedBlob,
)

logger = logging.getLogger(__name__)


# ---- runtime config --------------------------------------------------

_DEFAULT_TEMPLATE_DIRS: tuple[Path, ...] = (
    Path(
        os.environ.get(
            "ARTIFACT_TEMPLATES_PATH",
            str(Path(__file__).resolve().parent / "templates"),
        )
    ),
)

_ZWORD_TIMEOUT_S = float(os.environ.get("ARTIFACT_TEMPLATE_TIMEOUT_S", "60"))
_ZWORD_PAGE = int(os.environ.get("ARTIFACT_TEMPLATE_PAGE", "200"))
_ZWORD_MAX_PAGES = int(os.environ.get("ARTIFACT_TEMPLATE_MAX_PAGES", "20"))

_VALID_SEVERITIES: frozenset[str] = frozenset(
    {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
)

_SEVERITY_RANK: dict[str, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}

# CHAINMAP evidence grades. A matcher's natural output rarely exceeds
# E2 (anomaly) — getting to E3+ needs operator follow-up (decompile,
# positive+negative control, trust-boundary crossing). Templates
# declare the grade they emit at; downstream can gate promotion.
_VALID_EVIDENCE_GRADES: frozenset[str] = frozenset(
    {"E0", "E1", "E2", "E3", "E4", "E5"}
)

# Severity floors tied to evidence grade (per CHAINMAP-EVIDENCE.md):
# a finding with evidence quality below the floor gets clamped. An
# E2 finding (anomaly only) CANNOT emit CRITICAL — honest ceiling.
_SEVERITY_FLOOR_BY_EVIDENCE: dict[str, str] = {
    "E0": "INFO",
    "E1": "INFO",
    "E2": "LOW",  # anomaly — at most LOW without controls
    "E3": "MEDIUM",  # reproducible weakness with root cause
    "E4": "HIGH",  # confirmed security impact
    "E5": "CRITICAL",  # report-ready
}


# ---- template model --------------------------------------------------


@dataclass(frozen=True, slots=True)
class TemplateInfo:
    """Template classification + the operator-facing contract it ships.

    Carries the CHAINMAP evidence grading (E0–E5) and Submission
    Sentence template from the fork's own methodology
    (cheatsheets/CHAINMAP-EVIDENCE.md, skills/binary-report/SKILL.md):

    - `severity_ceiling` is the HIGHEST severity a matcher can emit;
      matchers clamp downward only. Prevents a "small change bumps
      every finding to CRIT" failure mode.
    - `evidence_grade` is the CHAINMAP grade the template naturally
      produces: E0 observation → E5 report-ready. A pure pipeline
      template (symbol existed, string matched) is E2 at best —
      proving E3+ requires operator follow-up with decompile, PoC,
      and cross-boundary demonstration.
    - `submission_sentence_template` carries the "As an attacker I
      could [action] against [victim] resulting in [harm], demonstrated
      by [evidence]" scaffold from skills/binary-report, with
      {placeholders} the matcher fills.
    - `positive_control` / `negative_control` document the A→A /
      A→B tests operator runs to promote a finding to PROVEN per
      AGENTS.md.

    Backwards compatible: legacy `severity` is accepted as an alias
    for severity_ceiling; the other fields default to None/E2 so
    v1 templates keep loading.
    """

    name: str
    severity_ceiling: str  # was `severity` in v1 — same clamp semantics
    evidence_grade: str  # one of E0..E5; defaults E2 at load
    bin_family: str | None  # awesome-binary-bugbounty family (BIN-MEM-001)
    chainmap_family: str | None  # CHAINMAP-FAMILIES slug (BINARY.STRCPY)
    cwe_ids: tuple[str, ...]
    chain_ids: tuple[str, ...]  # awesome-binary-bugbounty chain refs
    submission_sentence_template: str | None
    positive_control: str | None
    negative_control: str | None
    description: str | None = None


@dataclass(frozen=True, slots=True)
class Template:
    id: str
    info: TemplateInfo
    supports_kinds: frozenset[ArtifactKind]
    pipeline: tuple[dict[str, Any], ...]
    matchers: tuple[dict[str, Any], ...]
    source_path: str | None = None


# ---- loader ----------------------------------------------------------


def _parse_kind(value: str) -> ArtifactKind | None:
    v = (value or "").strip().lower()
    for kind in ArtifactKind:
        if kind.value.lower() == v:
            return kind
    return None


def _load_one_template(path: Path) -> Template | None:
    try:
        raw = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("template: %s unreadable: %s", path, exc)
        return None

    tid = raw.get("id")
    info_raw = raw.get("info") or {}
    if not isinstance(tid, str) or not tid.strip():
        logger.warning("template: %s missing id", path)
        return None

    # Accept legacy "severity" as alias for severity_ceiling so pre-
    # CHAINMAP templates keep loading. Honest ceiling discipline
    # (clamp by evidence grade) applies either way.
    sev_raw = info_raw.get("severity_ceiling") or info_raw.get("severity") or "INFO"
    severity = str(sev_raw).upper()
    if severity not in _VALID_SEVERITIES:
        logger.warning(
            "template: %s invalid severity_ceiling %r (allowed: %s)",
            path,
            severity,
            sorted(_VALID_SEVERITIES),
        )
        return None

    grade_raw = info_raw.get("evidence_grade") or "E2"
    evidence_grade = str(grade_raw).upper()
    if evidence_grade not in _VALID_EVIDENCE_GRADES:
        logger.warning(
            "template: %s invalid evidence_grade %r (allowed: %s)",
            path,
            evidence_grade,
            sorted(_VALID_EVIDENCE_GRADES),
        )
        return None

    # Clamp severity_ceiling to the evidence-grade floor so a template
    # that only emits E2 anomalies cannot declare itself CRITICAL —
    # directly enforces CHAINMAP state↔evidence contract at load time.
    floor = _SEVERITY_FLOOR_BY_EVIDENCE.get(evidence_grade, "INFO")
    if _SEVERITY_RANK[severity] > _SEVERITY_RANK[floor]:
        logger.info(
            "template %s: severity_ceiling %s > evidence-grade floor %s "
            "(grade %s); clamping",
            path,
            severity,
            floor,
            evidence_grade,
        )
        severity = floor

    cwe_ids_raw = info_raw.get("cwe_ids") or ()
    chain_ids_raw = info_raw.get("chain_ids") or ()
    info = TemplateInfo(
        name=str(info_raw.get("name") or tid),
        severity_ceiling=severity,
        evidence_grade=evidence_grade,
        bin_family=info_raw.get("bin_family") or None,
        chainmap_family=info_raw.get("chainmap_family") or None,
        cwe_ids=tuple(str(c) for c in cwe_ids_raw if c),
        chain_ids=tuple(str(c) for c in chain_ids_raw if c),
        submission_sentence_template=info_raw.get(
            "submission_sentence_template"
        ),
        positive_control=info_raw.get("positive_control"),
        negative_control=info_raw.get("negative_control"),
        description=info_raw.get("description"),
    )

    kinds_raw = raw.get("supports_kinds") or ()
    kinds = frozenset(
        {k for k in (_parse_kind(s) for s in kinds_raw) if k is not None}
    )
    if not kinds:
        logger.warning("template: %s has no supported kinds", path)
        return None

    # `or []` would collapse an empty-list field into a tuple and fail
    # the isinstance check below; use .get with a list default so an
    # empty `matchers: []` (valid — pipeline-only data collection) loads.
    pipeline_raw = raw.get("pipeline", [])
    if not isinstance(pipeline_raw, list):
        logger.warning("template: %s pipeline must be a list", path)
        return None

    matchers_raw = raw.get("matchers", [])
    if not isinstance(matchers_raw, list):
        logger.warning("template: %s matchers must be a list", path)
        return None

    return Template(
        id=tid.strip(),
        info=info,
        supports_kinds=kinds,
        pipeline=tuple(
            step for step in pipeline_raw if isinstance(step, dict)
        ),
        matchers=tuple(m for m in matchers_raw if isinstance(m, dict)),
        source_path=str(path),
    )


def load_templates(roots: Iterable[Path] | None = None) -> tuple[Template, ...]:
    out: list[Template] = []
    seen_ids: set[str] = set()
    for root in roots or _DEFAULT_TEMPLATE_DIRS:
        if not root.is_dir():
            continue
        for p in sorted(root.glob("*.json")):
            t = _load_one_template(p)
            if t is None:
                continue
            if t.id in seen_ids:
                logger.warning(
                    "template: duplicate id %r at %s (skipping)", t.id, p
                )
                continue
            seen_ids.add(t.id)
            out.append(t)
    return tuple(out)


# ---- pipeline runner -------------------------------------------------


@dataclass(slots=True)
class PipelineState:
    binary_id: str | None = None
    symbols: list[dict[str, Any]] = field(default_factory=list)
    strings: list[dict[str, Any]] = field(default_factory=list)
    caller_args: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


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


async def _op_import(state: PipelineState, step: dict, blob: IngestedBlob) -> bool:
    try:
        rc, stdout, _ = await _run_zword(
            _ZWORD_TIMEOUT_S, "import", str(blob.path)
        )
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return False
    if rc != 0:
        return False
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return False
    state.binary_id = payload.get("binary_id")
    return state.binary_id is not None


async def _op_symbols(state: PipelineState, step: dict, blob: IngestedBlob) -> bool:
    if state.binary_id is None:
        return False
    view = step.get("view", "imports")
    page_limit = int(step.get("page_limit", _ZWORD_MAX_PAGES))
    offset = 0
    pages = 0
    while pages < page_limit:
        try:
            rc, stdout, _ = await _run_zword(
                _ZWORD_TIMEOUT_S,
                "symbols",
                state.binary_id,
                "--view",
                str(view),
                "--offset",
                str(offset),
                "--limit",
                str(_ZWORD_PAGE),
            )
        except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
            return False
        if rc != 0:
            return False
        try:
            payload = json.loads(stdout.decode(errors="replace"))
        except json.JSONDecodeError:
            return False
        for s in payload.get("symbols") or ():
            if isinstance(s, dict):
                state.symbols.append(s)
        nxt = payload.get("next_offset")
        pages += 1
        if not isinstance(nxt, int) or nxt <= offset:
            break
        total = payload.get("total")
        if isinstance(total, int) and nxt >= total:
            break
        offset = nxt
    return True


async def _op_strings(state: PipelineState, step: dict, blob: IngestedBlob) -> bool:
    if state.binary_id is None:
        return False
    # Must have been strings-built first; do it if the template didn't ask.
    if not step.get("_built_already", False):
        try:
            await _run_zword(
                _ZWORD_TIMEOUT_S,
                "strings-build",
                state.binary_id,
            )
        except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
            return False
    query = step.get("query")
    encoding = step.get("encoding", "utf-8")
    limit = int(step.get("limit", 32))
    if not query:
        return False
    try:
        rc, stdout, _ = await _run_zword(
            _ZWORD_TIMEOUT_S,
            "strings",
            state.binary_id,
            "--query",
            str(query),
            "--encoding",
            str(encoding),
            "--limit",
            str(limit),
        )
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return False
    if rc != 0:
        return False
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return False
    for h in payload.get("hits") or ():
        if isinstance(h, dict):
            state.strings.append(h)
    return True


async def _op_caller_args(
    state: PipelineState, step: dict, blob: IngestedBlob
) -> bool:
    if state.binary_id is None:
        return False
    function = step.get("function")
    arg = step.get("arg", 1)
    limit = int(step.get("limit", 32))
    if not function:
        return False
    try:
        rc, stdout, _ = await _run_zword(
            _ZWORD_TIMEOUT_S,
            "caller-args",
            state.binary_id,
            str(function),
            "--arg",
            str(arg),
            "--limit",
            str(limit),
        )
    except (FileNotFoundError, asyncio.TimeoutError, TimeoutError):
        return False
    if rc != 0:
        return False
    try:
        payload = json.loads(stdout.decode(errors="replace"))
    except json.JSONDecodeError:
        return False
    sites: list[dict[str, Any]] = []
    for s in payload.get("call_sites") or ():
        if isinstance(s, dict):
            sites.append(s)
    state.caller_args[str(function)] = sites
    return True


_PIPELINE_OPS = {
    "import": _op_import,
    "symbols": _op_symbols,
    "strings": _op_strings,
    "caller_args": _op_caller_args,
}


async def run_pipeline(template: Template, blob: IngestedBlob) -> PipelineState:
    state = PipelineState()
    for step in template.pipeline:
        op = step.get("op")
        handler = _PIPELINE_OPS.get(op)
        if handler is None:
            logger.warning(
                "template %s: unknown pipeline op %r (skipping)",
                template.id,
                op,
            )
            continue
        ok = await handler(state, step, blob)
        if not ok:
            # Pipeline step failed (e.g. zword missing). Downstream
            # matchers still run against whatever state we have — a
            # symbols-only template that never got to caller_args
            # produces zero findings, honest.
            return state
    return state


# ---- matchers --------------------------------------------------------


def _severity_for_matcher(template: Template, matcher: dict) -> str:
    override = matcher.get("severity_override")
    if not override:
        return template.info.severity_ceiling
    override = str(override).upper()
    if override not in _VALID_SEVERITIES:
        return template.info.severity_ceiling
    # Downward-only clamp — matcher cannot raise severity above the
    # template's declared ceiling (itself already clamped by evidence
    # grade at load time).
    if (
        _SEVERITY_RANK[override]
        <= _SEVERITY_RANK[template.info.severity_ceiling]
    ):
        return override
    return template.info.severity_ceiling


def _render_submission_sentence(
    template: Template, placeholders: dict[str, Any]
) -> str | None:
    """Fill {placeholder} tokens in the template's Submission Sentence
    scaffold from skills/binary-report. Unfilled tokens stay as
    `[placeholder]` so the operator sees exactly which words still
    hedge — AGENTS.md: "If any word hedges ('could potentially', 'may
    allow', …) do not submit."
    """
    scaffold = template.info.submission_sentence_template
    if not scaffold:
        return None
    try:
        return scaffold.format_map(_PlaceholderFill(placeholders))
    except Exception:
        return scaffold


class _PlaceholderFill(dict):
    """format_map helper — unknown keys stay as [name] so operators
    see what's missing instead of getting a crash."""

    def __missing__(self, key: str) -> str:
        return f"[{key}]"


def _build_finding(
    template: Template,
    matcher: dict,
    sha256: str,
    marker: str,
    reason: str,
    extra_evidence: dict[str, Any] | None = None,
    submission_placeholders: dict[str, Any] | None = None,
) -> ArtifactFinding:
    severity = _severity_for_matcher(template, matcher)
    matched_at = f"template://{sha256}/{template.id}#{marker}"
    evidence: dict[str, Any] = {
        "template_id": template.id,
        "template_source": template.source_path,
        "matcher_type": matcher.get("type"),
        # CHAINMAP + awesome-binary-bugbounty taxonomy wiring — both
        # catalogs reach each finding without the operator stitching.
        "bin_family": template.info.bin_family,
        "chainmap_family": template.info.chainmap_family,
        "chain_ids": list(template.info.chain_ids),
        # CHAINMAP evidence contract (CHAINMAP-EVIDENCE.md).
        "evidence_grade": template.info.evidence_grade,
        "state_at_emission": "OBSERVATION",
        "severity_ceiling": template.info.severity_ceiling,
        # Submission-sentence scaffold (skills/binary-report). Any
        # [bracketed] slot in the rendered string is a word the
        # operator must replace with concrete evidence before submit.
        "submission_sentence": _render_submission_sentence(
            template, submission_placeholders or {}
        ),
        # Controls the operator runs to promote E2 → E3 → E4.
        "positive_control": template.info.positive_control,
        "negative_control": template.info.negative_control,
        "reason": reason,
    }
    if extra_evidence:
        evidence.update(extra_evidence)
    return ArtifactFinding(
        template_id=f"{template.id}.{marker}",
        severity=severity,
        matched_at=matched_at,
        cwe_ids=template.info.cwe_ids,
        description=reason,
        evidence=evidence,
    )


def _match_symbol_name_in(
    template: Template,
    matcher: dict,
    state: PipelineState,
    sha256: str,
) -> list[ArtifactFinding]:
    """Matches symbols in state.symbols whose name is in matcher.names.
    FP profile: matches ANY symbol with that name — including exports,
    not just imports. Templates should pair with a `symbols --view
    imports` pipeline step to narrow the scope."""
    names = frozenset(matcher.get("names") or ())
    if not names:
        return []
    out: list[ArtifactFinding] = []
    emit_per_match = bool(matcher.get("emit_per_match", True))
    seen: set[str] = set()
    for sym in state.symbols:
        name = sym.get("name")
        if not name or name not in names:
            continue
        if not emit_per_match and name in seen:
            continue
        seen.add(name)
        section = None
        slot_addr = None
        slots = sym.get("slots") or ()
        if slots and isinstance(slots[0], dict):
            section = slots[0].get("relocation_section")
            a = slots[0].get("address")
            if isinstance(a, int):
                slot_addr = hex(a)
        reason = (
            matcher.get("reason")
            or f"{template.info.name}: observed symbol {name}"
        )
        out.append(
            _build_finding(
                template,
                matcher,
                sha256,
                marker=f"{name}",
                reason=reason,
                extra_evidence={
                    "symbol": name,
                    "section": section,
                    "slot_address": slot_addr,
                },
                submission_placeholders={
                    "symbol": name,
                    "section": section or "-",
                    "slot_address": slot_addr or "-",
                },
            )
        )
    return out


def _match_string_regex(
    template: Template,
    matcher: dict,
    state: PipelineState,
    sha256: str,
) -> list[ArtifactFinding]:
    """Matches strings in state.strings whose text matches matcher.regex.
    Second-pass regex catches zword's substring-query false positives —
    the FP shield for zword.strings_hygiene's pattern."""
    pattern = matcher.get("regex")
    if not pattern:
        return []
    try:
        rx = re.compile(pattern, re.IGNORECASE if matcher.get("ignore_case") else 0)
    except re.error as exc:
        logger.warning(
            "template %s: regex %r invalid: %s", template.id, pattern, exc
        )
        return []
    reason_tpl = matcher.get("reason") or template.info.name
    out: list[ArtifactFinding] = []
    count = 0
    cap = int(matcher.get("max_findings", 32))
    for hit in state.strings:
        text = hit.get("text")
        if not isinstance(text, str) or not rx.search(text):
            continue
        marker = f"{hit.get('section', '-')}:{hex(hit.get('address', 0))}"
        out.append(
            _build_finding(
                template,
                matcher,
                sha256,
                marker=marker,
                reason=reason_tpl,
                extra_evidence={
                    "text_preview": text[:128],
                    "section": hit.get("section"),
                    "address": hit.get("address"),
                    "encoding": hit.get("encoding"),
                },
                submission_placeholders={
                    "text_preview": text[:48],
                    "section": hit.get("section") or "-",
                    "address": hex(hit.get("address") or 0),
                },
            )
        )
        count += 1
        if count >= cap:
            break
    return out


def _is_pure_constant_site(site: dict[str, Any]) -> bool:
    sources = site.get("sources") or ()
    if not sources:
        return False
    for src in sources:
        if not isinstance(src, dict):
            return False
        if src.get("kind") != "constant":
            return False
    return True


def _match_caller_constant(
    template: Template,
    matcher: dict,
    state: PipelineState,
    sha256: str,
) -> list[ArtifactFinding]:
    """Matches caller-args sites with a pure constant source for the
    chosen arg. FP shield: rejects any site whose source set contains
    parameter/load/call_result — real inputs are not credentials."""
    function = matcher.get("function")
    if not function:
        return []
    sites = state.caller_args.get(str(function)) or ()
    const_sites: list[str] = []
    for site in sites:
        if not isinstance(site, dict):
            continue
        if not _is_pure_constant_site(site):
            continue
        caller = site.get("caller")
        if isinstance(caller, dict):
            addr = caller.get("address")
            if isinstance(addr, str):
                const_sites.append(addr)
    if not const_sites:
        return []
    reason = (
        matcher.get("reason")
        or f"{function}() invoked with pure-constant argument — "
        "chain starter for credential-compare / fixed-tag detection"
    )
    return [
        _build_finding(
            template,
            matcher,
            sha256,
            marker=f"{function}@{const_sites[0]}",
            reason=reason,
            extra_evidence={
                "function": function,
                "total_sites": len(sites),
                "constant_sites": len(const_sites),
                "first_constant_site": const_sites[0],
                "pivot_hint": (
                    f"zword decompile <sha256> {const_sites[0]} — confirm "
                    "the literal"
                ),
            },
            submission_placeholders={
                "function": function,
                "caller_address": const_sites[0],
                "constant_sites": str(len(const_sites)),
            },
        )
    ]


_MATCHERS = {
    "symbol_name_in": _match_symbol_name_in,
    "string_regex": _match_string_regex,
    "caller_constant_arg": _match_caller_constant,
}


def apply_matchers(
    template: Template, state: PipelineState, sha256: str
) -> list[ArtifactFinding]:
    out: list[ArtifactFinding] = []
    for matcher in template.matchers:
        kind = matcher.get("type")
        handler = _MATCHERS.get(kind)
        if handler is None:
            logger.warning(
                "template %s: unknown matcher type %r", template.id, kind
            )
            continue
        try:
            out.extend(handler(template, matcher, state, sha256))
        except Exception as exc:
            logger.warning(
                "template %s matcher %s failed: %s", template.id, kind, exc
            )
    return out


# ---- TemplateProvider — the ArtifactProvider adapter -----------------


class TemplateProvider:
    """Wraps one Template as an ArtifactProvider. ARTIFACT_PROVIDERS can
    hold a mix of hardcoded Python providers and TemplateProvider
    instances — identical surface."""

    def __init__(self, template: Template):
        self._template = template

    @property
    def capability_name(self) -> str:
        return self._template.id

    @property
    def template(self) -> Template:
        return self._template

    def supports(self, kind: ArtifactKind) -> bool:
        return kind in self._template.supports_kinds

    async def _run_async(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        state = await run_pipeline(self._template, blob)
        return apply_matchers(self._template, state, blob.sha256)

    def run_sync(
        self, blob: IngestedBlob, scan_ctx: object
    ) -> list[ArtifactFinding]:
        try:
            loop = asyncio.get_event_loop()
            if loop.is_running():
                return asyncio.run_coroutine_threadsafe(
                    self._run_async(blob, scan_ctx), loop
                ).result(timeout=_ZWORD_TIMEOUT_S * 3 + 10)
        except RuntimeError:
            pass
        return asyncio.run(self._run_async(blob, scan_ctx))

    run = run_sync


def load_template_providers(
    roots: Iterable[Path] | None = None,
) -> tuple[TemplateProvider, ...]:
    return tuple(TemplateProvider(t) for t in load_templates(roots))
