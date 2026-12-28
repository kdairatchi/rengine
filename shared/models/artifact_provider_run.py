"""[sidecar-ok: new audit-log table for artifact-provider invocations — no existing stock row captures per-run CPU/RSS/exit_code, this is the dedicated signal.]

Space logs — one row per artifact-analysis provider invocation.

Each row is the audit trail for a single `(scan_id, capability_name,
binary_sha256)` tuple. The dispatcher in `stages/artifact_analysis/
stage.py::analyze_blob` emits one on every provider that ran — win
or fail, zero findings or many. This is the operator's "what did
the scanner actually do on this binary" view, and the backing data
for the `/marketplace/packs/{slug}/runs` endpoint.

Honest rules:
- A row is emitted for EVERY run, including the empty ones. Zero
  findings is still signal — it proves the provider ran.
- `log_tail` is short (last 400 chars). Full stdout/stderr is not
  persisted — operators turn on provider verbosity + check worker
  logs for the full story. Keep the DB bounded.
- `error` is non-null only when the provider raised. Zero-finding
  runs are not errors.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Index
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import text_column
from shared.utils.datetime import utc_now


class ArtifactProviderRun(SQLModel, table=True):
    __tablename__ = "artifact_provider_runs"
    __table_args__ = (
        Index(
            "ix_artifact_provider_runs_scan",
            "scan_id",
        ),
        Index(
            "ix_artifact_provider_runs_capability",
            "capability_name",
        ),
        Index(
            "ix_artifact_provider_runs_binary",
            "binary_sha256",
        ),
    )

    id: uuid.UUID = SQLField(default_factory=uuid.uuid4, primary_key=True)
    scan_id: uuid.UUID | None = SQLField(default=None)
    capability_name: str = SQLField(max_length=120)
    binary_sha256: str = SQLField(max_length=64)
    started_at: datetime = SQLField(default_factory=utc_now)
    duration_ms: int = SQLField(default=0)
    findings_count: int = SQLField(default=0)
    exit_code: int | None = SQLField(default=None)
    error: str | None = SQLField(default=None, max_length=400)
    log_tail: str | None = text_column()
    # Live metrics — populated for container runs via `docker stats`
    # sampling during the run. Hardcoded providers leave these at 0.
    # Operators use the peaks to spot runaway scanners and tune the
    # manifest's `memory` / `cpus` caps.
    cpu_pct_peak: float = SQLField(default=0.0)
    rss_bytes_peak: int = SQLField(default=0)
    container_name: str | None = SQLField(default=None, max_length=120)
    created_at: datetime = SQLField(default_factory=utc_now)
