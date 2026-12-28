"""Taxonomy registry — ars0n's 28 families × ~128 requirements loaded from YAML.

Lookups by family, pillar, requirement ID, CWE, or MASVS ref. Used by the
Vulnerability service to decorate findings with family-pillar-requirement IDs
alongside their existing CWE list.
"""

from __future__ import annotations

from shared.services.taxonomy.loader import (
    Family,
    Pillar,
    Requirement,
    TaxonomyRegistry,
    load_registry,
    registry,
)

__all__ = [
    "Family",
    "Pillar",
    "Requirement",
    "TaxonomyRegistry",
    "load_registry",
    "registry",
]
