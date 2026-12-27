"""Load ars0n's 28 taxonomy YAMLs into an in-memory registry.

Parsed once at module import. Call `registry()` to get the singleton.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from shared.logging import get_logger

logger = get_logger(__name__)

TAXONOMY_DIR = Path(__file__).resolve().parents[2] / "definitions" / "taxonomy"

# One primary family per requirement id. Pillar prefix is enforced:
# `AUTH-A-07` parses as family=AUTH, pillar=AUTH-A, requirement=AUTH-A-07.
_REQUIREMENT_ID = re.compile(r"^([A-Z]+)-([A-Z])-(\d{2})$")
_MASVS_REF = re.compile(r"\bM[A-Z]{3,}-\w+\b")


@dataclass(frozen=True, slots=True)
class Requirement:
    id: str
    pillar_code: str  # e.g. AUTH-A
    family_code: str  # e.g. AUTH
    name: str
    method: str = ""
    cwe: tuple[str, ...] = ()
    masvs: tuple[str, ...] = ()
    root_cause: str = ""
    applicable_to: tuple[str, ...] = ()
    failure: str = ""
    evidence_mode: str = ""
    impact: str = ""
    maps_to_hypothesis: tuple[str, ...] = ()
    uses_capability: tuple[str, ...] = ()
    cheatsheet_anchor: str = ""
    relationships: tuple[str, ...] = ()
    note: str = ""
    raw: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)


@dataclass(frozen=True, slots=True)
class Pillar:
    code: str  # e.g. AUTH-A
    family_code: str  # e.g. AUTH
    name: str
    requirement_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Family:
    code: str  # e.g. AUTH
    name: str
    owns: str = ""
    pillar_codes: tuple[str, ...] = ()
    requirement_ids: tuple[str, ...] = ()
    source_authorities: tuple[str, ...] = ()


class TaxonomyRegistry:
    """Immutable view of the taxonomy loaded from YAML."""

    __slots__ = ("_families", "_pillars", "_requirements", "_by_cwe", "_by_masvs")

    def __init__(
        self,
        families: dict[str, Family],
        pillars: dict[str, Pillar],
        requirements: dict[str, Requirement],
    ) -> None:
        self._families = families
        self._pillars = pillars
        self._requirements = requirements
        by_cwe: dict[str, list[str]] = {}
        by_masvs: dict[str, list[str]] = {}
        for rid, req in requirements.items():
            for cwe in req.cwe:
                by_cwe.setdefault(cwe, []).append(rid)
            for ref in req.masvs:
                by_masvs.setdefault(ref, []).append(rid)
        self._by_cwe = {k: tuple(v) for k, v in by_cwe.items()}
        self._by_masvs = {k: tuple(v) for k, v in by_masvs.items()}

    # ---- counts ----
    @property
    def families(self) -> tuple[Family, ...]:
        return tuple(self._families.values())

    @property
    def pillar_count(self) -> int:
        return len(self._pillars)

    @property
    def requirement_count(self) -> int:
        return len(self._requirements)

    # ---- lookups ----
    def family(self, code: str) -> Family | None:
        return self._families.get(code.upper())

    def pillar(self, code: str) -> Pillar | None:
        return self._pillars.get(code.upper())

    def requirement(self, requirement_id: str) -> Requirement | None:
        return self._requirements.get(requirement_id.upper())

    def by_cwe(self, cwe: str) -> tuple[Requirement, ...]:
        rids = self._by_cwe.get(cwe.upper(), ())
        return tuple(self._requirements[r] for r in rids if r in self._requirements)

    def by_masvs(self, ref: str) -> tuple[Requirement, ...]:
        rids = self._by_masvs.get(ref.upper(), ())
        return tuple(self._requirements[r] for r in rids if r in self._requirements)


def _tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    return (str(value),)


def _extract_masvs(req: dict[str, Any]) -> tuple[str, ...]:
    """MASVS refs may live in `masvs`, `owasp`, `references`, or inline in `note`."""
    refs: list[str] = []
    for field_name in ("masvs", "owasp_masvs", "references"):
        val = req.get(field_name)
        if val:
            for item in _tuple(val):
                refs.extend(_MASVS_REF.findall(item))
    note = req.get("note") or req.get("evidence_mode") or ""
    if note:
        refs.extend(_MASVS_REF.findall(str(note)))
    seen: dict[str, None] = {}
    for ref in refs:
        seen[ref] = None
    return tuple(seen)


def _load_family(path: Path) -> tuple[Family, list[Requirement]] | None:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        logger.warning("taxonomy YAML skipped", path=str(path), error=str(exc))
        return None
    if not isinstance(data, dict):
        return None
    family_code = str(data.get("family") or "").upper()
    if not family_code:
        return None
    reqs_in: list[dict[str, Any]] = data.get("requirements") or []
    requirements: list[Requirement] = []
    pillar_codes: dict[str, None] = {}
    for req in reqs_in:
        rid = str(req.get("id") or "").upper().strip()
        if not _REQUIREMENT_ID.match(rid):
            continue
        family_prefix, pillar_letter, _ = _REQUIREMENT_ID.match(rid).groups()
        if family_prefix != family_code:
            continue
        pillar_code = f"{family_code}-{pillar_letter}"
        pillar_codes[pillar_code] = None
        requirements.append(
            Requirement(
                id=rid,
                pillar_code=pillar_code,
                family_code=family_code,
                name=str(req.get("name") or ""),
                method=str(req.get("method") or ""),
                cwe=_tuple(req.get("cwe")),
                masvs=_extract_masvs(req),
                root_cause=str(req.get("root_cause") or ""),
                applicable_to=_tuple(req.get("applicable_to")),
                failure=str(req.get("failure") or ""),
                evidence_mode=str(req.get("evidence_mode") or ""),
                impact=str(req.get("impact") or ""),
                maps_to_hypothesis=_tuple(req.get("maps_to_hypothesis")),
                uses_capability=_tuple(req.get("uses_capability")),
                cheatsheet_anchor=str(req.get("cheatsheet_anchor") or ""),
                relationships=_tuple(req.get("relationships")),
                note=str(req.get("note") or ""),
                raw=req,
            )
        )
    family = Family(
        code=family_code,
        name=str(data.get("family_name") or family_code),
        owns="",
        pillar_codes=tuple(pillar_codes),
        requirement_ids=tuple(r.id for r in requirements),
        source_authorities=_tuple(data.get("source_authorities")),
    )
    return family, requirements


def _load_families_registry(path: Path) -> dict[str, dict[str, str]]:
    """Read families.yaml for the canonical name/owns strings."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return {}
    out: dict[str, dict[str, str]] = {}
    for item in (data or {}).get("families") or []:
        code = str(item.get("code") or "").upper()
        if not code:
            continue
        out[code] = {
            "name": str(item.get("name") or code),
            "owns": str(item.get("owns") or ""),
        }
    return out


def load_registry(directory: Path | None = None) -> TaxonomyRegistry:
    """Parse every taxonomy_*.yaml in `directory` and return the registry."""
    directory = directory or TAXONOMY_DIR
    canonical = _load_families_registry(directory / "families.yaml")

    families: dict[str, Family] = {}
    pillars: dict[str, Pillar] = {}
    requirements: dict[str, Requirement] = {}
    requirement_ids_per_pillar: dict[str, list[str]] = {}

    for yaml_path in sorted(directory.glob("taxonomy_*.yaml")):
        loaded = _load_family(yaml_path)
        if not loaded:
            continue
        family, reqs = loaded
        meta = canonical.get(family.code, {})
        if meta:
            family = Family(
                code=family.code,
                name=meta.get("name") or family.name,
                owns=meta.get("owns", ""),
                pillar_codes=family.pillar_codes,
                requirement_ids=family.requirement_ids,
                source_authorities=family.source_authorities,
            )
        families[family.code] = family
        for req in reqs:
            if req.id in requirements:
                logger.warning(
                    "duplicate requirement id",
                    id=req.id,
                    file=str(yaml_path),
                )
                continue
            requirements[req.id] = req
            requirement_ids_per_pillar.setdefault(req.pillar_code, []).append(req.id)

    for code, rids in requirement_ids_per_pillar.items():
        family_code = code.split("-", 1)[0]
        pillars[code] = Pillar(
            code=code,
            family_code=family_code,
            name=code,
            requirement_ids=tuple(rids),
        )

    logger.info(
        "taxonomy loaded",
        families=len(families),
        pillars=len(pillars),
        requirements=len(requirements),
    )
    return TaxonomyRegistry(families, pillars, requirements)


@lru_cache(maxsize=1)
def registry() -> TaxonomyRegistry:
    return load_registry()
