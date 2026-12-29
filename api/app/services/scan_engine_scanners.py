"""T-101 — aggregate every toggleable scanner for the scan-engine picker.

The gap this fills: operators can already toggle scanners per-scan via
`ScanContext.scanner_toggles`, but there has been no single endpoint
listing *what* toggle keys are valid. Keys come from four surfaces:

1. **Live-host scanners** — the `Scanner` enum in
   shared/definitions/vulnerabilities.py (nuclei, dalfox, krait, …).
2. **Artifact ingest Python providers** — `_HARDCODED_PROVIDERS` in
   stages/artifact_analysis/providers/__init__.py + the ingest-time
   subset in api/app/services/artifact.py.
3. **Artifact template providers** — JSON templates loaded from
   stages/artifact_analysis/templates/ at startup.
4. **Marketplace container + AI providers** — DB-loaded at scan time
   via load_container_providers / load_ai_providers.
5. **Source-audit providers** — strix.source_audit, noir.source_audit
   (T-100). Toggled via the `provider` field on a run, not the
   generic scanner_toggles; listed here so the UI can show them.

Returns a stage-grouped payload the UI renders as a checkbox list.
Toggles the operator sets map into `ScanContext.scanner_toggles`
exactly (keys = capability_name).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession

from shared.definitions.vulnerabilities import (
    ARTIFACT_SCANNER_LABELS,
    CENSUS_SCANNER_LABELS,
    DAST_SCANNER_LABELS,
    SCANNER_LABELS,
)
from shared.logging import get_logger
from stages.artifact_analysis.providers import ARTIFACT_PROVIDERS

logger = get_logger(__name__)

_INGEST_TIME_CAPS = frozenset(
    ("fork.elf.mitigation_audit", "fork.apk.audit", "fork.strings.secrets")
)


ScannerSource = Literal[
    "hardcoded",
    "template",
    "container",
    "ai",
    "source_audit",
    "enum",
]


@dataclass(frozen=True, slots=True)
class AvailableScanner:
    """One row the UI renders as a scanner-toggle checkbox."""

    capability_name: str
    label: str
    stage: str
    source: ScannerSource
    default_on: bool
    description: str = ""
    supports_kinds: tuple[str, ...] = field(default_factory=tuple)
    severity_ceiling: str | None = None

    def to_dict(self) -> dict:
        return {
            "capability_name": self.capability_name,
            "label": self.label,
            "stage": self.stage,
            "source": self.source,
            "default_on": self.default_on,
            "description": self.description,
            "supports_kinds": list(self.supports_kinds),
            "severity_ceiling": self.severity_ceiling,
        }


def _label_from_cap(cap: str) -> str:
    """Human label from a capability name — strip the fork./ns. prefix,
    title-case the suffix."""
    suffix = cap.split(".", 1)[-1] if "." in cap else cap
    return " ".join(w.capitalize() for w in suffix.replace("_", " ").split())


def _collect_live_host_scanners() -> list[AvailableScanner]:
    out: list[AvailableScanner] = []
    seen: set[str] = set()
    # vulnerability_scan (census)
    for cap, label in CENSUS_SCANNER_LABELS.items():
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=label,
                stage="vulnerability_scan",
                source="enum",
                default_on=True,
                description=f"Census scanner {label}",
            )
        )
        seen.add(cap)
    # dast_scan
    for cap, label in DAST_SCANNER_LABELS.items():
        if cap in seen:
            # same scanner can appear in multiple stages (nuclei is in
            # both) — surface each stage context separately.
            out.append(
                AvailableScanner(
                    capability_name=cap,
                    label=label,
                    stage="dast_scan",
                    source="enum",
                    default_on=cap == "nuclei",
                    description=f"DAST scanner {label}",
                )
            )
            continue
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=label,
                stage="dast_scan",
                source="enum",
                default_on=True,
                description=f"DAST scanner {label}",
            )
        )
        seen.add(cap)
    # artifact_analysis — sbom + vuln scanners that run against
    # ingested package artifacts
    for cap, label in ARTIFACT_SCANNER_LABELS.items():
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=label,
                stage="artifact_analysis",
                source="enum",
                default_on=False,  # opt-in; many need network / API keys
                description=f"Package scanner {label}",
            )
        )
    return out


def _collect_hardcoded_providers() -> list[AvailableScanner]:
    """The ArtifactProvider Python classes in ARTIFACT_PROVIDERS."""
    out: list[AvailableScanner] = []
    for p in ARTIFACT_PROVIDERS:
        cap = getattr(p, "capability_name", None)
        if not cap:
            continue
        # TemplateProvider is covered by _collect_template_providers;
        # skip it here so it only shows up once.
        if type(p).__name__ == "TemplateProvider":
            continue
        supports = tuple(
            k.value if hasattr(k, "value") else str(k)
            for k in getattr(p, "_SUPPORTED_KINDS", ())
            or []
        )
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=_label_from_cap(cap),
                stage="artifact_analysis",
                source="hardcoded",
                default_on=cap in _INGEST_TIME_CAPS,
                description=(p.__doc__ or "").strip().splitlines()[0]
                if p.__doc__
                else "",
                supports_kinds=supports,
            )
        )
    return out


def _collect_template_providers() -> list[AvailableScanner]:
    out: list[AvailableScanner] = []
    for p in ARTIFACT_PROVIDERS:
        if type(p).__name__ != "TemplateProvider":
            continue
        tmpl = getattr(p, "template", None)
        info = getattr(tmpl, "info", None) if tmpl else None
        cap = getattr(p, "capability_name", None) or ""
        supports = tuple(
            k.value if hasattr(k, "value") else str(k)
            for k in getattr(tmpl, "supports_kinds", ()) or ()
        )
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=getattr(info, "name", _label_from_cap(cap))
                if info
                else _label_from_cap(cap),
                stage="artifact_analysis",
                source="template",
                default_on=False,
                description="Template provider (JSON authored)",
                supports_kinds=supports,
                severity_ceiling=getattr(info, "severity_ceiling", None),
            )
        )
    return out


async def _collect_container_providers(
    session: AsyncSession,
) -> list[AvailableScanner]:
    """Marketplace DOCKER_IMAGE providers installed in the DB."""
    try:
        from shared.services.artifact_ingest.container_loader import (
            load_container_providers,
        )
    except Exception:  # noqa: BLE001
        return []
    try:
        providers = await load_container_providers(session)
    except Exception as exc:  # noqa: BLE001
        logger.warning("available-scanners: container loader failed: %s", exc)
        return []
    out: list[AvailableScanner] = []
    for p in providers:
        cap = p.capability_name
        supports = tuple(getattr(p._manifest, "supports_kinds", ()) or ())
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=_label_from_cap(cap),
                stage="artifact_analysis",
                source="container",
                default_on=True,
                description="Marketplace container pack",
                supports_kinds=supports,
            )
        )
    return out


async def _collect_ai_providers(session: AsyncSession) -> list[AvailableScanner]:
    try:
        from shared.services.artifact_ingest.ai_loader import load_ai_providers
    except Exception:  # noqa: BLE001
        return []
    try:
        providers = await load_ai_providers(session)
    except Exception as exc:  # noqa: BLE001
        logger.warning("available-scanners: AI loader failed: %s", exc)
        return []
    out: list[AvailableScanner] = []
    for p in providers:
        cap = getattr(p, "capability_name", None)
        if not cap:
            continue
        out.append(
            AvailableScanner(
                capability_name=cap,
                label=_label_from_cap(cap),
                stage="artifact_analysis",
                source="ai",
                default_on=False,  # AI runs cost money; opt-in
                description="AI-backed provider (marketplace pack)",
            )
        )
    return out


def _collect_source_audit_providers() -> list[AvailableScanner]:
    """Strix (T-41) + noir (T-100) source-audit backends."""
    return [
        AvailableScanner(
            capability_name="strix.source_audit",
            label="Strix (AI agent)",
            stage="source_audit",
            source="source_audit",
            default_on=False,
            description=(
                "Agentic source auditor — runs against a cloned source_repo "
                "chip. Requires an AiConnection + budget."
            ),
        ),
        AvailableScanner(
            capability_name="noir.source_audit",
            label="Noir (static)",
            stage="source_audit",
            source="source_audit",
            default_on=True,
            description=(
                "Deterministic source endpoint/alert scanner — passive-scan "
                "on, zero LLM cost."
            ),
        ),
    ]


async def build_available_scanners(
    session: AsyncSession,
) -> list[AvailableScanner]:
    """One flat, stable-ordered list for the UI to group by stage."""
    rows: list[AvailableScanner] = []
    rows.extend(_collect_live_host_scanners())
    rows.extend(_collect_hardcoded_providers())
    rows.extend(_collect_template_providers())
    rows.extend(await _collect_container_providers(session))
    rows.extend(await _collect_ai_providers(session))
    rows.extend(_collect_source_audit_providers())
    # Dedup — a capability_name that appears in multiple sources is a
    # bug on the provider side, but keep the first and log.
    seen: set[tuple[str, str]] = set()
    unique: list[AvailableScanner] = []
    for r in rows:
        key = (r.stage, r.capability_name)
        if key in seen:
            continue
        seen.add(key)
        unique.append(r)
    return unique
