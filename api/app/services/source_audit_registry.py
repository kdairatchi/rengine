"""T-A — Source-audit provider registry.

Operators were being gated to Strix (agent) + Noir (static) when the
fork already ships two more source-capable AI providers via the
marketplace: Vulnhuntr and Fabric. This registry surfaces every
installed source-audit backend and gives each one a settings schema
so the UI can render a provider-specific configuration form.

Four provider sources today:

| Slug       | Backend                        | Settings                                  |
|------------|--------------------------------|-------------------------------------------|
| noir       | Deterministic static (no LLM)  | passive_scan, probe_url                   |
| strix      | Agent runner (StrixRun)        | ai_connection_id, max_budget_usd, turns   |
| vulnhuntr  | Marketplace AI_PROVIDER (blob) | analyze_entry_points, strict, max_files   |
| fabric     | Marketplace AI_PROVIDER (blob) | pattern, timeout_s                        |

Vulnhuntr and Fabric only show up when an operator has installed the
corresponding MarketplacePack. The dispatch path for them clones the
source_repo chip, tars the tree, ingests as a blob, and runs just
that one provider via scanner_toggles — reuses the artifact_analysis
pipeline instead of forking a parallel one.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from sqlalchemy.ext.asyncio import AsyncSession
from sqlmodel import select

from shared.logging import get_logger
from shared.models.marketplace import (
    MarketplacePack,
    MarketplacePackKind,
    MarketplacePackState,
)

logger = get_logger(__name__)


ProviderSource = Literal["noir", "strix", "vulnhuntr", "fabric"]


@dataclass(frozen=True, slots=True)
class SourceAuditSettingField:
    """One form field in the settings schema."""

    name: str
    label: str
    type: Literal["string", "bool", "int", "float", "enum", "uuid"]
    default: Any = None
    description: str = ""
    required: bool = False
    options: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "label": self.label,
            "type": self.type,
            "default": self.default,
            "description": self.description,
            "required": self.required,
            "options": list(self.options),
        }


@dataclass(frozen=True, slots=True)
class SourceAuditProvider:
    """One source-audit backend the UI can offer."""

    slug: str
    label: str
    source: ProviderSource
    installed: bool
    description: str
    cost_class: Literal["free", "llm", "agent"]
    pack_slug: str | None = None
    settings: tuple[SourceAuditSettingField, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict:
        return {
            "slug": self.slug,
            "label": self.label,
            "source": self.source,
            "installed": self.installed,
            "description": self.description,
            "cost_class": self.cost_class,
            "pack_slug": self.pack_slug,
            "settings": [s.to_dict() for s in self.settings],
        }


# ---------- hardcoded backends ----------


def _noir_provider() -> SourceAuditProvider:
    return SourceAuditProvider(
        slug="noir",
        label="Noir (deterministic static)",
        source="noir",
        installed=True,
        description=(
            "Static source endpoint + passive-scan rule engine. Fast, "
            "zero LLM cost, no credential needed. Emits endpoint inventory "
            "+ severity-graded alerts."
        ),
        cost_class="free",
        settings=(
            SourceAuditSettingField(
                name="passive_scan",
                label="Passive scan",
                type="bool",
                default=True,
                description="Run noir's passive-scan rules (-P). Adds alerts beyond raw endpoint listing.",
            ),
            SourceAuditSettingField(
                name="probe_url",
                label="Probe URL (optional)",
                type="string",
                default=None,
                description="If set, noir will probe this live base URL against discovered endpoints.",
            ),
            SourceAuditSettingField(
                name="source_index",
                label="source_repo index",
                type="int",
                default=0,
                description="Which source_repo chip to scan when the binary has more than one.",
            ),
        ),
    )


def _strix_provider() -> SourceAuditProvider:
    return SourceAuditProvider(
        slug="strix",
        label="Strix (AI agent)",
        source="strix",
        installed=True,
        description=(
            "Agentic source auditor — invokes the Strix binary against "
            "the cloned source tree with a budget-bounded LLM loop. "
            "Needs an AiConnection + budget."
        ),
        cost_class="agent",
        settings=(
            SourceAuditSettingField(
                name="ai_connection_id",
                label="AI connection",
                type="uuid",
                default=None,
                required=True,
                description="AiConnection row to use for the LLM provider. Operator picks from the dropdown.",
            ),
            SourceAuditSettingField(
                name="max_budget_usd",
                label="Max budget (USD)",
                type="float",
                default=3.0,
                description="Hard dollar cap for the run. Strix exits with code 42 when budget is hit.",
            ),
            SourceAuditSettingField(
                name="max_turns",
                label="Max turns",
                type="int",
                default=80,
                description="Hard turn cap for the agent loop (defense-in-depth with budget).",
            ),
            SourceAuditSettingField(
                name="instruction",
                label="Instruction override (optional)",
                type="string",
                default=None,
                description="Free-text instruction prepended to the run.",
            ),
            SourceAuditSettingField(
                name="source_index",
                label="source_repo index",
                type="int",
                default=0,
                description="Which source_repo chip to scan when the binary has more than one.",
            ),
        ),
    )


# ---------- marketplace-backed backends ----------


def _vulnhuntr_provider(pack: MarketplacePack) -> SourceAuditProvider:
    meta = pack.metadata_json or {}
    return SourceAuditProvider(
        slug=pack.slug,
        label=f"Vulnhuntr · {pack.slug}",
        source="vulnhuntr",
        installed=True,
        pack_slug=pack.slug,
        description=(
            "protectai/vulnhuntr — entry-point-driven LLM scanner for "
            "Python/JS source. Runs in a docker image with the pack's "
            "credential. Spend bounded by file-count cap."
        ),
        cost_class="llm",
        settings=(
            SourceAuditSettingField(
                name="analyze_entry_points",
                label="Entry-point paths (comma-separated)",
                type="string",
                default=meta.get("vulnhuntr_analyze") or "",
                description=(
                    "Explicit file paths inside the source tree to analyze. "
                    "If empty, vulnhuntr scans the whole tree (costly)."
                ),
            ),
            SourceAuditSettingField(
                name="strict_entry_points",
                label="Require entry points",
                type="bool",
                default=bool(meta.get("vulnhuntr_strict", False)),
                description="When on, run is skipped unless entry-point paths are set.",
            ),
            SourceAuditSettingField(
                name="max_files",
                label="Max files",
                type="int",
                default=int(meta.get("vulnhuntr_max_files", 200)),
                description="Hard cap on files extracted from the source tar. Protects LLM spend.",
            ),
            SourceAuditSettingField(
                name="source_index",
                label="source_repo index",
                type="int",
                default=0,
                description="Which source_repo chip to scan when the binary has more than one.",
            ),
        ),
    )


def _fabric_provider(pack: MarketplacePack) -> SourceAuditProvider:
    meta = pack.metadata_json or {}
    return SourceAuditProvider(
        slug=pack.slug,
        label=f"Fabric · {meta.get('fabric_pattern') or pack.slug}",
        source="fabric",
        installed=True,
        pack_slug=pack.slug,
        description=(
            "danielmiessler/fabric — pattern-driven LLM analysis. Runs "
            "one pattern against the source tar; useful for threat-model "
            "summaries, code-smell audits, documentation pulls."
        ),
        cost_class="llm",
        settings=(
            SourceAuditSettingField(
                name="fabric_pattern",
                label="Pattern slug",
                type="string",
                default=meta.get("fabric_pattern", "summarize"),
                description="Fabric pattern name. See danielmiessler/fabric for the full list.",
            ),
            SourceAuditSettingField(
                name="fabric_timeout_s",
                label="Timeout (seconds)",
                type="int",
                default=int(meta.get("fabric_timeout_s", 180)),
                description="Hard wall-clock cap for the fabric invocation.",
            ),
            SourceAuditSettingField(
                name="source_index",
                label="source_repo index",
                type="int",
                default=0,
                description="Which source_repo chip to scan when the binary has more than one.",
            ),
        ),
    )


async def build_source_audit_providers(
    session: AsyncSession,
) -> list[SourceAuditProvider]:
    """Return every installed source-audit backend, hardcoded + marketplace."""
    rows: list[SourceAuditProvider] = [_noir_provider(), _strix_provider()]

    try:
        q = select(MarketplacePack).where(
            MarketplacePack.kind == MarketplacePackKind.AI_PROVIDER.value,
            MarketplacePack.state == MarketplacePackState.INSTALLED.value,
        )
        packs = (await session.execute(q)).scalars().all()
    except Exception as exc:  # noqa: BLE001
        logger.warning("source-audit registry: marketplace query failed: %s", exc)
        packs = []

    for pack in packs:
        meta = pack.metadata_json or {}
        runner = (meta.get("runner_type") or "").lower()
        if runner == "vulnhuntr":
            rows.append(_vulnhuntr_provider(pack))
        elif runner == "fabric":
            rows.append(_fabric_provider(pack))
        # Other runner types (future: semgrep-ai, codeql-ai) land here.

    return rows
