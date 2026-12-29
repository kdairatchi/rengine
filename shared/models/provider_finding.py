"""[sidecar-ok: Phase 3a SQLModel persistence for ProviderFinding dataclass declared in Phase 1 at shared/definitions/provider_finding.py. Phase 1 kept the dataclass sqlmodel-free so Phase 2's config/scope could import it in a dep-light test env. This file is the SQLModel + table — fulfills the Phase 3 ownership note from the dataclass docstring. Not a parallel to BinaryFinding: ProviderFinding is target-shaped (URL/host/endpoint) where BinaryFinding is blob-shaped (binary_id/path/line). See Decision B in docs/strix-cli-v1.8.md §12.]

ProviderFinding — SQLModel + `provider_findings` table.

One row per normalized provider-emitted finding. Phase 3b's runner
writes rows; the API serves them; Phase 5-02 correlation joins them
across providers by fingerprint.

Column shape mirrors the dataclass
(`shared/definitions/provider_finding.py`) field-for-field. The
dataclass stays the authoritative SHAPE so streaming parsers in
Phase 3b can construct instances before the DB session touches them.

Uniqueness / history (operator Phase 3a review):

- UNIQUE (run_id, provider, fingerprint). Per-run dedup only.
  `fingerprint` is deliberately STABLE across runs (same bug →
  same fingerprint; see dataclass `fingerprint()`), so a UNIQUE
  on (provider, fingerprint) alone would collapse history and
  break Phase 5-05 diff mode + Phase 5-02 cross-run correlation.
  Per-run uniqueness keeps every run's findings as a distinct row
  while still allowing dedup on retry inside a single run.

- "Seen in N runs" can be answered at read time via a GROUP BY
  on (provider, fingerprint) or a Phase 5-02 correlation table.

Scale pins (operator Phase 3a review):

- `vuln_class` is VARCHAR(64), not 32. Verbose class strings like
  `insecure_direct_object_reference` (34 chars) would have silently
  truncated at 32. Match the dataclass's open Literal.
- `severity` has a CHECK constraint restricting it to one of
  critical/high/medium/low/info/unknown — matches the dataclass's
  `Severity` Literal. This set is INTENTIONALLY TIGHT (operator
  Phase 3a.1 flag): if a future Strix agent emits "informational"
  or a new severity vocabulary, the insert MUST FAIL LOUDLY so a
  parser upgrade is forced rather than drifting silently. Phase
  3b's runner normalizes incoming strings to this set and rejects
  anything else at the app layer BEFORE the CHECK fires.
- `confidence` has a CHECK constraint for 0.0..1.0 — matches the
  dataclass + Phase 2's `strix_confidence_floor` clamp. Column is
  NOT NULL with DEFAULT 0.0, so a pre-scored finding (runner
  hasn't finished falsification) still inserts cleanly.

Cross-provider identity (operator Phase 3a.1 flag):

- `run_id` is a VARCHAR(64) string, not a foreign key. Cross-provider
  by design — Phase 5+ roadmap has vulnhuntr / nuclei / other
  run-type providers emitting under their own id schemes. For
  Strix rows, `run_id == str(strix_runs.id)` and the pairing is
  `provider='strix' AND run_id=strix_runs.id::text`. For other
  providers, their own table name + id goes in. No FK preserves
  that portability; enforce at the app layer.
- Phase 5-02 correlation joins with this exact predicate:
  `provider_findings.run_id = strix_runs.id::text AND
   provider_findings.provider = 'strix'`.

Money (operator Phase 3a review):

- `cost_usd` is `Numeric(12, 6)`, not Float. Float accumulation
  across thousands of findings drifts and Phase 5-04 correlation
  double-counts; Numeric keeps the audit log reconciliation exact.
- StrixRun.max_budget_usd / spent_usd are still Float (Phase 1
  oversight). Planned Phase 3b-α commit converts them — kept out
  of this commit because that change touches every writer and
  deserves its own review.

Audit + suppression (operator Phase 3a review):

- `suppressed` + `suppressed_reason` land now so Phase 6-01's
  exploit gate + inline suppression don't need a migration later.
  Default false.
- `stderr_tail` is capped at 8 KiB and scrubbed for obvious secret
  patterns (sk-, ghp_, AKIA, JWT `eyJ`-prefixed, Fernet tokens)
  via `_scrub_stderr()`. Authoritative audit log remains
  `audit.py` (hash-chained); `stderr_tail` is best-effort only.

What this file does NOT own:

- The `provider_finding_correlation` join table (Phase 5-02 owns it).
- Any write-service wrapper. Phase 3b's runner calls `session.add`
  directly; there's no inventory writer like BinaryFinding has yet.
- Audit integration. Phase 3b's runner writes the audit record
  AFTER a successful finding insert, not from inside this model.
"""

from __future__ import annotations

import decimal
import re
import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, Index, Numeric, UniqueConstraint
from sqlmodel import Field as SQLField
from sqlmodel import SQLModel

from shared.models.fields import json_dict, text_column
from shared.utils.datetime import utc_now

# Cap for the best-effort stderr tail; longer bodies get the last
# 8 KiB. The authoritative container stderr is kept in the audit
# log elsewhere.
STDERR_TAIL_MAX_BYTES = 8 * 1024

# Severity / confidence enums match the Phase 1 dataclass. Pinned
# as module constants so the test suite can re-use them.
SEVERITY_VALUES: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "info",
    "unknown",
)

# Obvious-secret patterns that `_scrub_stderr` redacts BEFORE a row
# lands in Postgres. Best-effort — the authoritative hashed audit
# log is the source of truth. One line per pattern so reviewers can
# add / disable individually.
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),         # OpenAI / Anthropic
    re.compile(r"sk-ant-[A-Za-z0-9_-]{30,}"),     # Anthropic explicit
    re.compile(r"ghp_[A-Za-z0-9]{30,}"),          # GitHub PAT
    re.compile(r"gho_[A-Za-z0-9]{30,}"),          # GitHub OAuth
    re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),      # GitLab PAT
    re.compile(r"AKIA[0-9A-Z]{16}"),              # AWS access key id
    re.compile(r"ASIA[0-9A-Z]{16}"),              # AWS temp key id
    re.compile(                                   # JWT (three dotted b64)
        r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    ),
    re.compile(r"gAAAAA[A-Za-z0-9_-]{30,}"),      # Fernet token prefix
    re.compile(                                   # Bearer tokens
        r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{20,}"
    ),
)

_REDACTED = "<redacted:secret>"


def _scrub_stderr(text: str) -> str:
    """Return `text` capped at STDERR_TAIL_MAX_BYTES and with
    obvious-secret substrings redacted.

    Cap first (tail), then redact — so a secret that straddles the
    cut line is at most half-captured. Not a replacement for a
    hash-chained audit log; call this only for the convenience
    `stderr_tail` column.
    """
    if text is None:
        return ""
    encoded = text.encode("utf-8", "replace")
    if len(encoded) > STDERR_TAIL_MAX_BYTES:
        encoded = encoded[-STDERR_TAIL_MAX_BYTES:]
    trimmed = encoded.decode("utf-8", "replace")
    for pat in _SECRET_PATTERNS:
        trimmed = pat.sub(_REDACTED, trimmed)
    return trimmed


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

    `run_id` is a string, not a FK on `strix_runs`, by design — the
    Phase 5+ roadmap lets vulnhuntr / nuclei / other run-type
    providers plug in without a polymorphic FK dance. For Strix
    rows, `run_id` is the `strix_runs.id` UUID rendered as a string;
    other providers use their own id scheme. Enforced at the app
    layer, not the DB.
    """

    __tablename__ = "provider_findings"
    __table_args__ = (
        UniqueConstraint(
            "run_id",
            "provider",
            "fingerprint",
            name="uq_provider_findings_run_provider_fp",
        ),
        CheckConstraint(
            "severity IN ('critical','high','medium','low','info','unknown')",
            name="ck_provider_findings_severity",
        ),
        CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="ck_provider_findings_confidence_range",
        ),
        Index("ix_provider_findings_run_id", "run_id"),
        Index(
            "ix_provider_findings_target_class",
            "target",
            "vuln_class",
        ),
        Index("ix_provider_findings_severity", "severity"),
        # Cross-run timelines: "all findings this provider emitted,
        # most recent first" without a seq scan.
        Index(
            "ix_provider_findings_provider_created",
            "provider",
            "created_at",
        ),
        # Historical occurrences of a specific bug: GROUP BY the
        # first two, order by the third.
        Index(
            "ix_provider_findings_provider_fp_created",
            "provider",
            "fingerprint",
            "created_at",
        ),
    )

    id: uuid.UUID = SQLField(
        default_factory=uuid.uuid4,
        primary_key=True,
    )
    run_id: str = SQLField(max_length=64, index=True)
    provider: str = SQLField(max_length=64)
    provider_version: str = SQLField(max_length=64)
    target: str = SQLField(max_length=2000)
    vuln_class: str = SQLField(max_length=64)
    severity: str = SQLField(max_length=16)
    title: str = SQLField(max_length=500)
    fingerprint: str = SQLField(max_length=16)
    confidence: float = SQLField(default=0.0)
    # Decimal money: Numeric(12, 6) holds values up to 999_999.999999
    # — four orders of magnitude over Strix's own plausible per-run
    # cap, fine-grained enough for sub-cent LLM pricing.
    cost_usd: decimal.Decimal = SQLField(
        default=decimal.Decimal("0"),
        sa_type=Numeric(12, 6),
    )
    runtime_ms: int = SQLField(default=0)
    evidence_json: dict = json_dict()
    metadata_json: dict = json_dict()
    stderr_tail: str | None = text_column()
    # Phase 6-01 exploit gate + inline suppression land here. Default
    # false so existing readers stay correct without a WHERE clause.
    suppressed: bool = SQLField(default=False)
    suppressed_reason: str | None = text_column()
    created_at: datetime = SQLField(
        default_factory=utc_now,
        index=True,
    )


__all__ = [
    "ProviderFinding",
    "SEVERITY_VALUES",
    "STDERR_TAIL_MAX_BYTES",
    "_scrub_stderr",
]
