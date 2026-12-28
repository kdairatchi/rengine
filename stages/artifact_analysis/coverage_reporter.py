"""Coverage reporter — turn catalog family coverage from a doc stat
into a visible per-scan finding.

The awesome-binary-bugbounty catalog declares 16 BIN-* families. Our
live providers (hardcoded + template-driven) each claim one or more
families via provider-capabilities.json. At the end of a scan the set
of families our providers TOUCHED on this binary is derivable from
the finding set (by bin_family evidence tag and by CWE-id lookup).

This reporter emits ONE InfoFinding per scan listing the families
present in the catalog but **not hit** by any provider on this binary.
It exists to make "what we DIDN'T scan" visible per-ingest — the
honesty layer on top of the ChainResolver, which only surfaces chains
when their edges all match.

Mirrors ChainResolver's shape:
  - loads once at construction
  - pure `report(findings)` call at use
  - returns an ArtifactFinding ready for the stage result
  - returns None when the catalog is missing (never raises)

Severity is ALWAYS "INFO" — coverage gaps are observations, not
vulnerabilities. Operators who want to extend coverage pick an
uncovered family from this finding and write a template for it.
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
class _CatalogShape:
    all_family_ids: frozenset[str]
    family_names: dict[str, str]
    family_summaries: dict[str, str]
    cwe_to_families: dict[int, tuple[str, ...]]
    providers_claim_families: frozenset[str]


def _load_catalog(override: Path | None) -> _CatalogShape | None:
    roots = (override,) if override is not None else _DEFAULT_CATALOG_ROOTS
    root = next((r for r in roots if r and r.is_dir()), None)
    if root is None:
        return None
    tx_path = root / "taxonomy.json"
    cap_path = root / "provider-capabilities.json"
    if not tx_path.exists() or not cap_path.exists():
        return None
    try:
        tx = json.loads(tx_path.read_text())
        cap = json.loads(cap_path.read_text())
    except (json.JSONDecodeError, OSError) as exc:
        logger.warning("coverage_reporter: catalog unreadable: %s", exc)
        return None

    all_fam_ids: set[str] = set()
    fam_names: dict[str, str] = {}
    fam_summ: dict[str, str] = {}
    cwe_to_fam: dict[int, set[str]] = {}
    for fam in tx.get("families") or ():
        fid = fam.get("id")
        if not fid:
            continue
        all_fam_ids.add(fid)
        fam_names[fid] = fam.get("name") or fid
        fam_summ[fid] = fam.get("summary") or ""
        for leaf in fam.get("leaves") or ():
            for cwe in leaf.get("cwe_candidates") or ():
                try:
                    cwe_to_fam.setdefault(int(cwe), set()).add(fid)
                except (TypeError, ValueError):
                    continue
    providers_fam: set[str] = set()
    for pp in cap.get("providers") or ():
        for fid in pp.get("family_ids") or ():
            providers_fam.add(fid)

    return _CatalogShape(
        all_family_ids=frozenset(all_fam_ids),
        family_names=dict(fam_names),
        family_summaries=dict(fam_summ),
        cwe_to_families={k: tuple(sorted(v)) for k, v in cwe_to_fam.items()},
        providers_claim_families=frozenset(providers_fam),
    )


class CoverageReporter:
    """Emit a per-scan InfoFinding listing families not touched by any
    provider's output on this binary.

    Construction loads the catalog once. `report(findings)` is pure.
    Returns None when the catalog is missing or there's nothing
    uncovered worth reporting (every family touched).
    """

    def __init__(self, catalog_root: Path | None = None):
        self._catalog: _CatalogShape | None = _load_catalog(catalog_root)

    @property
    def catalog_loaded(self) -> bool:
        return self._catalog is not None

    def _families_hit_by(self, findings: Iterable[ArtifactFinding]) -> set[str]:
        """Which BIN-* families did at least one finding on this binary
        actually touch? Two signals: evidence.bin_family direct tag,
        and CWE-id → family lookup."""
        if self._catalog is None:
            return set()
        hit: set[str] = set()
        for f in findings:
            # Direct evidence tag — a provider explicitly stated the family.
            ev = getattr(f, "evidence", None) or {}
            bf = ev.get("bin_family") if isinstance(ev, dict) else None
            if isinstance(bf, str) and bf:
                # strip the leaf suffix "-NNN" if present
                hit.add(bf.rsplit("-", 1)[0] if "-" in bf[4:] else bf)
            # CWE-mediated — a provider emitted CWEs that map to families
            for cwe_tag in getattr(f, "cwe_ids", None) or ():
                parsed = _parse_cwe(cwe_tag)
                if parsed is None:
                    continue
                hit.update(self._catalog.cwe_to_families.get(parsed, ()))
        # Filter to families the catalog knows about
        return hit & self._catalog.all_family_ids

    def report(
        self, findings: Iterable[ArtifactFinding], sha256: str
    ) -> ArtifactFinding | None:
        """Build the per-scan coverage finding. Returns None when the
        catalog isn't loaded, or when the provider fleet claims zero
        families (nothing meaningful to report)."""
        if self._catalog is None or not self._catalog.providers_claim_families:
            return None

        findings_list = list(findings)
        hit_families = self._families_hit_by(findings_list)

        # Two separate gap lenses operators care about:
        # (a) "families the catalog defines but our provider fleet never
        #     claims" — architectural blind spot, never covered on any scan
        # (b) "families our fleet CAN cover but this binary didn't trigger"
        #     — this scan's negative space; useful but less actionable
        fleet_blind = sorted(
            self._catalog.all_family_ids - self._catalog.providers_claim_families
        )
        scan_negative = sorted(
            self._catalog.providers_claim_families - hit_families
        )

        if not fleet_blind and not scan_negative:
            return None

        return ArtifactFinding(
            template_id="coverage.binary_families",
            severity="INFO",
            matched_at=f"coverage://{sha256}",
            cwe_ids=(),
            description=(
                "Coverage report: the awesome-binary catalog knows "
                f"{len(self._catalog.all_family_ids)} families; this "
                f"scan touched {len(hit_families)}, left "
                f"{len(scan_negative)} claimed-but-untriggered, and "
                f"{len(fleet_blind)} have NO provider wired at all. "
                "Zero-coverage families are the real gap — pick one and "
                "write a template."
            ),
            evidence={
                "families_hit_this_scan": sorted(hit_families),
                "families_claimed_by_fleet_not_hit_here": scan_negative,
                "families_with_no_provider": fleet_blind,
                "family_names": {
                    fid: self._catalog.family_names[fid]
                    for fid in fleet_blind
                },
                "catalog_source": (
                    "awesome-binary-bugbounty/data/"
                    "{taxonomy,provider-capabilities}.json"
                ),
                "action_hint": (
                    "To cover a BIN-* family, add a JSON template under "
                    "stages/artifact_analysis/templates/ and register it "
                    "in provider-capabilities.json. See zword-weak-rng-"
                    "imports.json for a minimal example."
                ),
            },
        )
