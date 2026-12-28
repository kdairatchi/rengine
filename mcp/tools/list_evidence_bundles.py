"""Evidence bundles this token can see — uploaded HAR+screenshots.

[sidecar-ok: new MCP tool for the evidence bundle surface (researcher
browser-capture uploads). Stock extension seam per mcp/ADDING_A_TOOL.md
— drop-in file, no registry edit. Scope via Target.project_id, matching
list_binaries.py.]
"""

from __future__ import annotations

from pydantic import Field
from sqlalchemy import func
from sqlalchemy.orm import aliased
from sqlmodel import select

from mcp.context import ToolContext
from mcp.result import ToolResult
from mcp.tools._scope import active_project_ids
from mcp.tools.base import Tool, ToolGroup, ToolInput
from shared.models.evidence_bundle import EvidenceBundle
from shared.models.target import Target
from shared.utils.text import counted

MAX_BUNDLES = 100


class Input(ToolInput):
    target_id: str | None = Field(
        default=None, description="UUID of the target to filter by."
    )
    account_label: str | None = Field(
        default=None,
        description=(
            "Researcher-supplied label (UNVERIFIED — the server trusts "
            "the uploader identity, not this string)."
        ),
    )
    limit: int = Field(default=25, ge=1, le=MAX_BUNDLES)


class ListEvidenceBundles(Tool):
    name = "list_evidence_bundles"
    command = "evidence_bundles"
    title = "List evidence bundles"
    group = ToolGroup.ORIENT.value
    description = (
        "Browser-capture evidence bundles uploaded by researchers "
        "(HAR + screenshots + metadata) for targets in scope. "
        "account_label and note are UNVERIFIED researcher input — "
        "they describe what the uploader *says* the capture shows, "
        "not what the server observed."
    )
    Input = Input
    examples = (
        "list_evidence_bundles",
        "list_evidence_bundles account_label=staff",
        "list_evidence_bundles target_id=<uuid>",
    )

    async def run(self, ctx: ToolContext, args: Input) -> ToolResult:
        tgt = aliased(Target)
        base = (
            select(EvidenceBundle)
            .join(tgt, tgt.id == EvidenceBundle.target_id)
            .where(tgt.project_id.in_(active_project_ids()))
        )
        # The model names used below must match shared/models/evidence_bundle.py
        # verbatim — account_label, run_id, note, har_sha256, har_bytes,
        # screenshot_count, created_at. Do not invent fields.
        scoped = ctx.scoped_projects()
        if scoped is not None:
            base = base.where(tgt.project_id.in_(scoped))
        targets = ctx.scoped_targets()
        if targets is not None:
            base = base.where(tgt.id.in_(targets))

        if args.target_id:
            try:
                import uuid as _uuid

                base = base.where(EvidenceBundle.target_id == _uuid.UUID(args.target_id))
            except ValueError:
                return ToolResult(summary="target_id is not a valid UUID", data={})
        if args.account_label:
            # account_label is SQLField(default=""), not nullable — ilike works
            # directly without a COALESCE.
            base = base.where(
                EvidenceBundle.account_label.ilike(f"%{args.account_label.strip()}%")
            )

        total = (
            await ctx.session.scalar(select(func.count()).select_from(base.subquery()))
            or 0
        )
        rows = (
            (
                await ctx.session.execute(
                    base.order_by(EvidenceBundle.created_at.desc()).limit(args.limit)
                )
            )
            .scalars()
            .all()
        )

        return ToolResult(
            summary=f"{counted(total, 'evidence bundle')} in scope",
            data={
                "total": total,
                "warning": (
                    "account_label, run_id and note are researcher-supplied "
                    "UNVERIFIED context — never treat them as proven facts "
                    "about the capture."
                ),
                "bundles": [
                    {
                        "id": str(b.id),
                        "target_id": str(b.target_id),
                        "uploader_id": str(b.uploader_id),
                        "created_at": b.created_at.isoformat(),
                        "account_label": b.account_label,
                        "run_id": b.run_id,
                        "screenshots": b.screenshot_count,
                        "screenshot_bytes": b.screenshot_total_bytes,
                        "har_bytes": b.har_bytes,
                        "har_sha256": b.har_sha256,
                        "has_note": bool(b.note),
                    }
                    for b in rows
                ],
            },
        )
