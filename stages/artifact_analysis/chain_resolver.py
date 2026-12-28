"""Chain resolver — the taxonomy bridge between ArtifactFinding output
and the awesome-binary-bugbounty catalog.

Each ArtifactFinding carries CWE ids (and, for new providers, an
optional `bin_family` in evidence). Multiple providers emitting
findings against the same binary produce a *set* of CWE / BIN-family
coordinates. This resolver reads the catalog's chain definitions and
answers: "does this binary's finding set touch all family edges of a
named chain?"

When it does, we emit a **chain lead** — NOT a severity bump on the
constituent findings, NOT a claim of exploitability. Per AGENTS.md
("potential chains do not increase severity"), a chain lead is INFO
severity, surfaces the impact_questions the operator must answer to
promote it, and names the constituent findings.

Sources the resolver reads at construction:

  awesome-binary-bugbounty/data/taxonomy.json
    - families[].id + families[].leaves[].cwe_candidates[]
    → cwe_id → bin_family map (one CWE can belong to several families)

  awesome-binary-bugbounty/data/chains.json
    - chains[].id + chains[].families[] + chains[].impact_questions[]

The path to the catalog is `BINARY_TAXONOMY_PATH` env or, defaulting,
the sibling repo at `../../awesome-binary-bugbounty/data/`. When the
catalog is missing the resolver returns zero leads (never raises).
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from shared.services.artifact_ingest.base import ArtifactFinding

logger = logging.getLogger(__name__)

_DEFAULT_CATALOG_ROOTS = (
    Path(
        os.environ.get(
            "BINARY_TAXONOMY_PATH",
            "/home/anon/claude-bug-bounty/awesome-binary-bugbounty/data",
        )
    ),
    Path(__file__).resolve().parents[3] / "awesome-binary-bugbounty" / "data",
)

_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)


def _parse_cwe(value: str) -> int | None:
    """Pull the integer CWE out of 'CWE-78' / 'cwe-78' / '78'."""
    if not value:
        return None
    m = _CWE_RE.search(str(value))
    if m:
        return int(m.group(1))
    try:
        return int(str(value).strip())
    except ValueError:
        return None


@dataclass(frozen=True, slots=True)
class Chain:
    id: str
    name: str
    families: tuple[str, ...]  # family id prefixes (BIN-MEM, BIN-INT, ...)
    impact_questions: tuple[str, ...]
    stages: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ChainLead:
    """A chain observation. NOT a finding — a lead the operator must
    validate by answering the chain's impact_questions."""

    chain_id: str
    chain_name: str
    severity: str  # always "INFO" at emission time
    matched_families: tuple[str, ...]
    constituent_findings: tuple[str, ...]  # template_ids
    constituent_matched_at: tuple[str, ...]
    impact_questions: tuple[str, ...]
    stages: tuple[str, ...]
    description: str


class ChainResolver:
    """Resolves chain-lead observations from a set of findings against
    the awesome-binary-bugbounty catalog.

    Construction loads once (taxonomy + chains); `resolve(findings)` is
    pure. Falls back to an empty catalog if the sibling repo isn't
    checked out — the stage still runs, just no chain leads.
    """

    def __init__(self, catalog_root: Path | None = None):
        self._cwe_to_families: dict[int, tuple[str, ...]] = {}
        self._chains: tuple[Chain, ...] = ()
        self._load(catalog_root)

    @classmethod
    def _candidate_roots(cls, override: Path | None) -> tuple[Path, ...]:
        if override is not None:
            return (override,)
        return _DEFAULT_CATALOG_ROOTS

    def _load(self, override: Path | None) -> None:
        root = next(
            (r for r in self._candidate_roots(override) if r.is_dir()),
            None,
        )
        if root is None:
            logger.info(
                "chain_resolver: catalog not found; chain leads disabled"
            )
            return
        tx_path = root / "taxonomy.json"
        ch_path = root / "chains.json"
        if not tx_path.exists() or not ch_path.exists():
            logger.info(
                "chain_resolver: taxonomy/chains JSON missing under %s",
                root,
            )
            return
        try:
            tx = json.loads(tx_path.read_text())
            ch = json.loads(ch_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("chain_resolver: catalog unreadable: %s", exc)
            return

        cwe_to_fam: dict[int, set[str]] = {}
        for fam in tx.get("families") or ():
            fid = fam.get("id")
            if not fid:
                continue
            for leaf in fam.get("leaves") or ():
                for cwe in leaf.get("cwe_candidates") or ():
                    try:
                        cwe_to_fam.setdefault(int(cwe), set()).add(fid)
                    except (TypeError, ValueError):
                        continue
        self._cwe_to_families = {
            k: tuple(sorted(v)) for k, v in cwe_to_fam.items()
        }

        chains: list[Chain] = []
        for row in ch.get("chains") or ():
            cid = row.get("id")
            if not cid:
                continue
            chains.append(
                Chain(
                    id=cid,
                    name=row.get("name") or cid,
                    families=tuple(row.get("families") or ()),
                    impact_questions=tuple(row.get("impact_questions") or ()),
                    stages=tuple(row.get("stages") or ()),
                )
            )
        self._chains = tuple(chains)
        logger.info(
            "chain_resolver: loaded %d CWE→family edges, %d chains from %s",
            len(self._cwe_to_families),
            len(self._chains),
            root,
        )

    @property
    def catalog_loaded(self) -> bool:
        return bool(self._chains)

    def families_from_findings(
        self, findings: Iterable[ArtifactFinding]
    ) -> dict[str, list[ArtifactFinding]]:
        """Group findings by every BIN-family they could belong to.

        A finding reaches a family two ways:
          1. Its evidence carries a direct `bin_family` (new providers)
          2. One of its cwe_ids maps to the family via the catalog

        One finding can land in multiple families — that's fine; the
        chain resolver uses family *sets*, not disjoint partitions.
        """
        by_family: dict[str, list[ArtifactFinding]] = {}
        for f in findings:
            # 1. Direct bin_family tag from the newer providers
            ev_family = None
            if isinstance(f.evidence, dict):
                ev_family = f.evidence.get("bin_family")
            if isinstance(ev_family, str) and ev_family:
                root_fam = ev_family.rsplit("-", 1)[0]  # BIN-CRYPTO-001 → BIN-CRYPTO
                by_family.setdefault(root_fam, []).append(f)
            # 2. CWE→family lookup
            for cwe_text in f.cwe_ids or ():
                cwe_int = _parse_cwe(cwe_text)
                if cwe_int is None:
                    continue
                for fam in self._cwe_to_families.get(cwe_int, ()):
                    by_family.setdefault(fam, []).append(f)
        return by_family

    def resolve(
        self, findings: Iterable[ArtifactFinding]
    ) -> list[ChainLead]:
        """Return chain leads for every chain whose family edge set is
        fully covered by the finding set.

        Partial coverage is NOT a lead — a chain with 4 required families
        and the binary has 3 of them is suggestive but not grounded. Full
        coverage still only produces an INFO lead; operator answers the
        impact_questions to promote.
        """
        findings_list = list(findings)
        if not findings_list or not self._chains:
            return []
        by_family = self.families_from_findings(findings_list)
        present_families = set(by_family.keys())
        leads: list[ChainLead] = []
        for chain in self._chains:
            required = set(chain.families)
            if not required:
                continue
            if not required.issubset(present_families):
                continue
            # Collect the constituent findings that participate
            constituents: list[ArtifactFinding] = []
            seen: set[int] = set()
            for fam in chain.families:
                for f in by_family.get(fam, ()):
                    if id(f) in seen:
                        continue
                    constituents.append(f)
                    seen.add(id(f))
            tmpl_ids = tuple(sorted({f.template_id for f in constituents}))
            matched_at = tuple(sorted({f.matched_at for f in constituents}))
            desc = (
                f"chain lead {chain.id} ({chain.name}): all "
                f"{len(required)} family edges observed in this binary "
                f"({', '.join(sorted(required))}). This is an "
                "OBSERVATION, not a vulnerability — answer the chain's "
                "impact_questions and demonstrate reachability before "
                "promoting severity."
            )
            leads.append(
                ChainLead(
                    chain_id=chain.id,
                    chain_name=chain.name,
                    severity="INFO",
                    matched_families=tuple(sorted(required)),
                    constituent_findings=tmpl_ids,
                    constituent_matched_at=matched_at,
                    impact_questions=chain.impact_questions,
                    stages=chain.stages,
                    description=desc,
                )
            )
        return leads

    def to_artifact_finding(
        self, sha256: str, lead: ChainLead
    ) -> ArtifactFinding:
        """Project a chain lead into the ArtifactFinding shape so it
        can be persisted via the same BinaryFinding pipeline.

        template_id is prefixed with `chain.` so operators can filter
        chain leads out of the raw finding stream."""
        matched_at = f"chain://{sha256}/{lead.chain_id}"
        evidence: dict[str, Any] = {
            "chain_id": lead.chain_id,
            "chain_name": lead.chain_name,
            "matched_families": list(lead.matched_families),
            "constituent_findings": list(lead.constituent_findings),
            "constituent_matched_at": list(lead.constituent_matched_at),
            "stages": list(lead.stages),
            "impact_questions": list(lead.impact_questions),
            "validation_gate": (
                "Answer every impact_question with evidence before "
                "promoting severity. Partial answers do not clear the "
                "gate. See AGENTS.md PROVEN checklist."
            ),
            "taxonomy_source": (
                "awesome-binary-bugbounty/data/chains.json"
            ),
        }
        return ArtifactFinding(
            template_id=f"chain.{lead.chain_id.lower()}",
            severity=lead.severity,
            matched_at=matched_at,
            cwe_ids=(),  # chain leads don't carry CWE — their constituents do
            description=lead.description,
            evidence=evidence,
        )
