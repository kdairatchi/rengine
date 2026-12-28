"""Binaries this token can see — kda fork, artifact pipeline.

[sidecar-ok: new MCP tool for a new domain surface (binary artifacts
from the artifact ingest pipeline). Stock extension seam per
mcp/ADDING_A_TOOL.md — drop-in file, no registry edit. Mirrors
list_targets.py one-to-one.]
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
from shared.models.binary import Binary, BinaryTargetLink
from shared.models.target import Target
from shared.utils.text import counted

MAX_BINARIES = 100


class Input(ToolInput):
    contains: str | None = Field(
        default=None,
        description="Only binaries whose filename or sha256 contains this text.",
    )
    kind: str | None = Field(
        default=None,
        description="Filter by ArtifactKind value (apk, elf, pe, macho, …).",
    )
    limit: int = Field(default=50, ge=1, le=MAX_BINARIES)


class ListBinaries(Tool):
    name = "list_binaries"
    command = "binaries"
    value_field = "contains"
    title = "List binary artifacts"
    group = ToolGroup.ORIENT.value
    description = (
        "Binary artifacts (APKs, executables) ingested for targets in scope. "
        "Each row carries sha256, kind, arch, filename, size and the targets "
        "it has been linked to."
    )
    Input = Input
    examples = ("list_binaries", "list_binaries kind=apk", "list_binaries contains=.apk")

    async def run(self, ctx: ToolContext, args: Input) -> ToolResult:
        # Scope: a binary is visible when at least one of its target links
        # points at a target inside this token's project scope.
        tgt = aliased(Target)
        link = aliased(BinaryTargetLink)

        base = (
            select(Binary)
            .join(link, link.binary_id == Binary.id)
            .join(tgt, tgt.id == link.target_id)
            .where(tgt.project_id.in_(active_project_ids()))
        )
        scoped = ctx.scoped_projects()
        if scoped is not None:
            base = base.where(tgt.project_id.in_(scoped))
        targets = ctx.scoped_targets()
        if targets is not None:
            base = base.where(tgt.id.in_(targets))

        if args.contains:
            needle = args.contains.strip()
            base = base.where(
                Binary.original_filename.ilike(f"%{needle}%")
                | Binary.sha256.ilike(f"%{needle}%")
            )
        if args.kind:
            base = base.where(Binary.kind == args.kind.lower())

        base = base.distinct()
        total = (
            await ctx.session.scalar(select(func.count()).select_from(base.subquery()))
            or 0
        )
        rows = (
            (
                await ctx.session.execute(
                    base.order_by(Binary.last_seen.desc()).limit(args.limit)
                )
            )
            .scalars()
            .all()
        )

        return ToolResult(
            summary=f"{counted(total, 'binary artifact')} in scope",
            data={
                "total": total,
                "binaries": [
                    {
                        "id": str(b.id),
                        "sha256": b.sha256,
                        "kind": b.kind,
                        "arch": b.arch,
                        "filename": b.original_filename,
                        "size_bytes": b.size_bytes,
                        "first_seen": b.first_seen.isoformat(),
                        "last_seen": b.last_seen.isoformat(),
                    }
                    for b in rows
                ],
            },
        )
