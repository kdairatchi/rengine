"""Look up taxonomy requirements by id, family, pillar, CWE, or MASVS ref.

The taxonomy ships with the fork (`shared/definitions/taxonomy/*.yaml` — 28
families, 434 pillars, ~3,458 requirements from ars0n's CHAINMAP V5 set).
Findings decorate with requirement IDs alongside their existing CWE list;
this tool is how an agent discovers which requirements apply.
"""

from __future__ import annotations

from pydantic import Field

from mcp.context import ToolContext
from mcp.result import ToolResult
from mcp.tools.base import Tool, ToolGroup, ToolInput


class Input(ToolInput):
    requirement_id: str | None = Field(
        default=None,
        description=(
            "Exact requirement id to look up (e.g. AUTH-A-07, BINARY-A-01, "
            "MOBILE-H-03). Returns the full requirement with CWE, MASVS, "
            "root cause, failure mode, impact, and capability hints."
        ),
    )
    family: str | None = Field(
        default=None,
        description=(
            "Family code to list requirements from (e.g. AUTH, BINARY, MOBILE, "
            "CLOUD, CRYPTO). Returns the family's pillars + requirement ids."
        ),
    )
    pillar: str | None = Field(
        default=None,
        description=(
            "Pillar code to list requirements under (e.g. AUTH-A, BINARY-C). "
            "Returns the pillar's requirements."
        ),
    )
    cwe: str | None = Field(
        default=None,
        description=(
            "CWE id to reverse-index on (e.g. CWE-287). Returns every "
            "requirement in the taxonomy that references this CWE."
        ),
    )
    masvs: str | None = Field(
        default=None,
        description=(
            "OWASP MASVS reference to look up (e.g. MSTG-STORAGE-1). Returns "
            "every mobile requirement that references it."
        ),
    )
    limit: int = Field(
        default=25,
        ge=1,
        le=100,
        description="Maximum results to return for bulk queries.",
    )


class TaxonomyFind(Tool):
    name = "taxonomy_find"
    title = "Find taxonomy requirement"
    description = (
        "Query the fork's taxonomy (28 families, 434 pillars, ~3,458 "
        "requirements derived from ars0n's CHAINMAP V5). Look up a requirement "
        "by id, list a family's or pillar's requirements, or reverse-index "
        "by CWE or MASVS reference. Use this to decorate findings with "
        "requirement ids beyond their CWE."
    )
    capability = "read"
    group = ToolGroup.INTERROGATE.value
    examples = (
        "taxonomy_find requirement_id=AUTH-A-07",
        "taxonomy_find family=BINARY",
        "taxonomy_find cwe=CWE-287",
        "taxonomy_find masvs=MSTG-STORAGE-1",
    )
    Input = Input

    async def run(self, ctx: ToolContext, args: Input) -> ToolResult:
        from shared.services.taxonomy import registry  # noqa: PLC0415

        reg = registry()

        if args.requirement_id:
            req = reg.requirement(args.requirement_id)
            if not req:
                return ToolResult(
                    summary=f"No taxonomy requirement {args.requirement_id}.",
                )
            return ToolResult(
                summary=f"{req.id}: {req.name}",
                data={
                    "id": req.id,
                    "family": req.family_code,
                    "pillar": req.pillar_code,
                    "name": req.name,
                    "method": req.method,
                    "cwe": list(req.cwe),
                    "masvs": list(req.masvs),
                    "root_cause": req.root_cause,
                    "applicable_to": list(req.applicable_to),
                    "failure": req.failure,
                    "evidence_mode": req.evidence_mode,
                    "impact": req.impact,
                    "maps_to_hypothesis": list(req.maps_to_hypothesis),
                    "uses_capability": list(req.uses_capability),
                    "cheatsheet_anchor": req.cheatsheet_anchor,
                    "relationships": list(req.relationships),
                },
            )

        if args.family:
            fam = reg.family(args.family)
            if not fam:
                return ToolResult(summary=f"No family {args.family}.")
            rids = list(fam.requirement_ids)[: args.limit]
            return ToolResult(
                summary=(
                    f"{fam.code}: {len(fam.requirement_ids)} requirements across "
                    f"{len(fam.pillar_codes)} pillars"
                ),
                data={
                    "code": fam.code,
                    "name": fam.name,
                    "owns": fam.owns,
                    "pillars": list(fam.pillar_codes),
                    "requirement_ids": rids,
                    "source_authorities": list(fam.source_authorities),
                    "truncated": len(fam.requirement_ids) > args.limit,
                },
            )

        if args.pillar:
            pil = reg.pillar(args.pillar)
            if not pil:
                return ToolResult(summary=f"No pillar {args.pillar}.")
            rids = list(pil.requirement_ids)[: args.limit]
            return ToolResult(
                summary=f"{pil.code}: {len(pil.requirement_ids)} requirements",
                data={
                    "code": pil.code,
                    "family": pil.family_code,
                    "requirement_ids": rids,
                    "truncated": len(pil.requirement_ids) > args.limit,
                },
            )

        if args.cwe:
            reqs = reg.by_cwe(args.cwe)
            top = reqs[: args.limit]
            return ToolResult(
                summary=f"{args.cwe}: {len(reqs)} requirements reference this CWE.",
                data={
                    "cwe": args.cwe,
                    "matches": [
                        {"id": r.id, "family": r.family_code, "name": r.name}
                        for r in top
                    ],
                    "truncated": len(reqs) > args.limit,
                },
            )

        if args.masvs:
            reqs = reg.by_masvs(args.masvs)
            top = reqs[: args.limit]
            return ToolResult(
                summary=f"{args.masvs}: {len(reqs)} requirements reference this ref.",
                data={
                    "masvs": args.masvs,
                    "matches": [
                        {"id": r.id, "family": r.family_code, "name": r.name}
                        for r in top
                    ],
                    "truncated": len(reqs) > args.limit,
                },
            )

        return ToolResult(
            summary=(
                f"Taxonomy loaded: {len(reg.families)} families, "
                f"{reg.pillar_count} pillars, {reg.requirement_count} requirements. "
                "Pass requirement_id, family, pillar, cwe, or masvs to query."
            ),
            data={
                "families": [
                    {"code": f.code, "name": f.name, "requirements": len(f.requirement_ids)}
                    for f in reg.families
                ],
            },
        )
