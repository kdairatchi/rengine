"""[sidecar-ok: Phase 3a SQLModel persistence for ProviderFinding dataclass declared in Phase 1 at shared/definitions/provider_finding.py. Phase 1 kept the dataclass sqlmodel-free so Phase 2's config/scope could import it in a dep-light test env. This file is the SQLModel + table — fulfills the Phase 3 ownership note from the dataclass docstring. Not a parallel to BinaryFinding: ProviderFinding is target-shaped (URL/host/endpoint) where BinaryFinding is blob-shaped (binary_id/path/line). See Decision B in docs/strix-cli-v1.8.md §12.]

ProviderFinding — SQLModel + `provider_findings` table.

One row per normalized provider-emitted finding. Phase 3b's runner
writes rows; the API serves them; Phase 5-02 correlation joins them
across providers by fingerprint.

Column shape mirrors the dataclass (`shared/definitions/provider_finding.py`)
field-for-field. The dataclass stays the authoritative SHAPE so
streaming parsers in Phase 3b can construct instances before the
DB session touches them.

Indexes:

- (`provider`, `fingerprint`): unique. Re-runs of the same provider
  on the same (target, class, title) collapse to one row — triage
  decisions survive retries.
- (`run_id`): list-by-run (the StrixRun detail page reads this).
- (`target`, `vuln_class`): cross-run joins for Phase 5 correlation.
- (`severity`): dashboard rollups.

What this file does NOT own:

- The `provider_finding_correlation` join table (Phase 5-02 owns it).
- Any write-service wrapper. Phase 3b's runner calls `session.add`
  directly; there's no inventory writer like BinaryFinding has yet.
- Audit integration. Phase 3b's runner writes the audit record
  AFTER a successful finding insert, not from inside this model.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Index, UniqueConstraint
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, text_column
from shared.utils.datetime import utc_now


class ProviderFinding(SQLModel, table=True):
    """One row per normalized provider finding.

    `fingerprint` is derived from the Phase 1 dataclass's
    `fingerprint()` method and MUST match that derivation — if the
    dataclass changes its fingerprint recipe, this table is where
    the drift would be observable. A test in Phase 3a cross-checks
    the two.

    `evidence_json` is a free-shape dict mirroring the dataclass
    Evidence structure: `{"poc": str, "reachability": {...} or None,
    "falsification_verdict": str, "raw_output": str}`. Kept json so
    a provider version bump doesn't force a migration.
    """

    __tablename__ = "provider_findings"
    __table_args__ = (
        UniqueConstraint(
            "provider",
            "fingerprint",
            name="uq_provider_findings_provider_fingerprint",
        ),
        Index("ix_provider_findings_run_id", "run_id"),
        Index(
            "ix_provider_findings_target_class",
            "target",
            "vuln_class",
        ),
        Index("ix_provider_findings_severity", "severity"),
    )

    id: uuid.UUID = SQLField(
        default_factory=uuid.uuid4,
        primary_key=True,
    )
    # run_id is NOT a FK on strix_runs because Phase 5+ can plug
    # non-Strix run-providers into the same table; the column is a
    # string so vulnhuntr runs, nuclei runs, etc. can emit under
    # their own id schemes without a polymorphic FK dance.
    run_id: str = SQLField(max_length=64, index=True)
    provider: str = SQLField(max_length=64)
    provider_version: str = SQLField(max_length=64)
    target: str = SQLField(max_length=2000)
    vuln_class: str = SQLField(max_length=32)
    severity: str = SQLField(max_length=16)
    title: str = SQLField(max_length=500)
    fingerprint: str = SQLField(max_length=16)
    confidence: float = SQLField(default=0.0)
    cost_usd: float = SQLField(default=0.0)
    runtime_ms: int = SQLField(default=0)
    evidence_json: dict = json_dict()
    metadata_json: dict = json_dict()
    stderr_tail: str | None = text_column()
    created_at: datetime = SQLField(
        default_factory=utc_now,
        index=True,
    )


__all__ = ["ProviderFinding"]
