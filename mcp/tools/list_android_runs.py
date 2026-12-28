"""Android dynamic-analysis runs this token can see.

[sidecar-ok: new MCP tool for the Android run surface (redroid + Frida
pipeline). Stock extension seam per mcp/ADDING_A_TOOL.md — drop-in file,
no registry edit. Scoping routes through project membership, mirroring
every other list_* tool.]
"""

from __future__ import annotations

from pydantic import Field
from sqlalchemy import func
from sqlmodel import select

from mcp.context import ToolContext
from mcp.result import ToolResult
from mcp.tools._scope import active_project_ids
from mcp.tools.base import Tool, ToolGroup, ToolInput
from shared.models.android_run import ANDROID_RUN_STATES, AndroidRun
from shared.utils.text import counted

MAX_RUNS = 100


class Input(ToolInput):
    binary_id: str | None = Field(
        default=None, description="UUID of the binary (APK) to filter by."
    )
    state: str | None = Field(
        default=None,
        description=f"State filter — one of {', '.join(ANDROID_RUN_STATES)}.",
    )
    runtime: str | None = Field(
        default=None,
        description="Runtime slot filter (redroid is the only implemented value).",
    )
    limit: int = Field(default=25, ge=1, le=MAX_RUNS)


class ListAndroidRuns(Tool):
    name = "list_android_runs"
    command = "android_runs"
    title = "List Android dynamic-analysis runs"
    group = ToolGroup.ORIENT.value
    description = (
        "Android dynamic-analysis runs (redroid + Frida) for binaries in scope. "
        "Each row carries run_id, binary_id, state, runtime, start/finish, "
        "exit_code and a finding count. State lifecycle: "
        "queued → running → succeeded|failed."
    )
    Input = Input
    examples = (
        "list_android_runs",
        "list_android_runs state=succeeded",
        "list_android_runs runtime=redroid",
    )

    async def run(self, ctx: ToolContext, args: Input) -> ToolResult:
        # Rows without project_id (orphans — predate lane 10) are hidden
        # from scoped tokens; an unrestricted token sees everything.
        base = select(AndroidRun).where(
            AndroidRun.project_id.in_(active_project_ids())
        )
        scoped = ctx.scoped_projects()
        if scoped is not None:
            base = base.where(AndroidRun.project_id.in_(scoped))

        if args.binary_id:
            try:
                import uuid as _uuid

                base = base.where(AndroidRun.binary_id == _uuid.UUID(args.binary_id))
            except ValueError:
                return ToolResult(summary="binary_id is not a valid UUID", data={})
        if args.state:
            s = args.state.lower()
            if s not in ANDROID_RUN_STATES:
                return ToolResult(
                    summary=f"state must be one of {', '.join(ANDROID_RUN_STATES)}",
                    data={},
                )
            base = base.where(AndroidRun.state == s)
        if args.runtime:
            base = base.where(AndroidRun.runtime == args.runtime.lower())

        total = (
            await ctx.session.scalar(select(func.count()).select_from(base.subquery()))
            or 0
        )
        rows = (
            (
                await ctx.session.execute(
                    base.order_by(AndroidRun.created_at.desc()).limit(args.limit)
                )
            )
            .scalars()
            .all()
        )

        def _findings_count(row: AndroidRun) -> int:
            rj = row.result_json or {}
            findings = rj.get("findings") if isinstance(rj, dict) else None
            return len(findings) if isinstance(findings, list) else 0

        return ToolResult(
            summary=f"{counted(total, 'android run')} in scope",
            data={
                "total": total,
                "runs": [
                    {
                        "id": str(r.id),
                        "binary_id": str(r.binary_id),
                        "state": r.state,
                        "runtime": r.runtime,
                        "exit_code": r.exit_code,
                        "created_at": r.created_at.isoformat(),
                        "started_at": r.started_at.isoformat()
                        if r.started_at
                        else None,
                        "finished_at": r.finished_at.isoformat()
                        if r.finished_at
                        else None,
                        "findings": _findings_count(r),
                    }
                    for r in rows
                ],
            },
        )
