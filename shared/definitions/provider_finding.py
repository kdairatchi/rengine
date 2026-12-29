"""[sidecar-ok: Decision B — ProviderFinding sits BESIDE BinaryFinding, not inside it. BinaryFinding is blob-shaped (binary_id/path/line); a campaign-level run-provider finding is target-shaped (URL/endpoint/PoC/reachability). Merging them would be the source of tomorrow's "what does this column mean" bug. See docs/strix-cli-v1.8.md §12 Decision B.]

ProviderFinding — normalized shape every `run`-type provider emits.

Matches the master-prompt §1.4 schema exactly. One schema so Phase 5
correlation can join across providers (Strix / future Vulnhuntr DAST
extension / Nuclei / etc.) on the same endpoint without special-casing
each provider.

This file deliberately holds only the SHAPE. The SQLModel + table +
service land with Phase 2/3 — not every finding is persisted (there
are in-flight normalization stages where it's a transient dataclass).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal


Severity = Literal["critical", "high", "medium", "low", "info", "unknown"]

FalsificationVerdict = Literal[
    "confirmed",     # positive exploit / cross-boundary test passed
    "refuted",       # control test ran and failed — not exploitable
    "inconclusive",  # ran but the signal was ambiguous
    "not_attempted", # a report-only (read-only) run never tried
]


# Vuln classes a `run`-type provider can emit. Superset of Vulnhuntr's
# enum. Correlation joins on this string, so the names are the authority
# for cross-provider overlap counting. Keep lowercase, no spaces.
VulnClass = Literal[
    "idor",
    "sqli",
    "xss",
    "ssrf",
    "rce",
    "lfi",
    "afo",           # arbitrary file overwrite
    "ssti",
    "deserialization",
    "path_traversal",
    "open_redirect",
    "csrf",
    "auth_bypass",
    "info_disclosure",
    "other",
]


@dataclass(frozen=True, slots=True)
class Reachability:
    """Source → sinks path. `path` is the ordered node names between
    source and sink (handler, controller, model, etc.). Empty when the
    provider does not have call-graph telemetry."""

    source: str = ""
    sink: str = ""
    path: tuple[str, ...] = field(default_factory=tuple)
    hop_count: int = 0
    sanitizer_seen: bool = False


@dataclass(frozen=True, slots=True)
class Evidence:
    """What a human reads to decide whether to pay out.

    `poc` is executable — a curl, a HAR snippet, a GraphQL mutation,
    always escapable in a Markdown fence by the UI renderer.
    `raw_output` is the provider's untranslated verbatim text; the
    UI never evaluates it, just shows it inside an untrusted-wrapper."""

    poc: str = ""
    reachability: Reachability | None = None
    falsification_verdict: FalsificationVerdict = "not_attempted"
    raw_output: str = ""


@dataclass(frozen=True, slots=True)
class ProviderFinding:
    """A provider-emitted finding, normalized.

    IDs are strings not UUIDs at this layer — the dataclass lives
    inside streaming / parsing hot paths where an integer run number
    or a nonce fragment is fine. The persistence layer (Phase 3)
    converts to UUIDs on insert.
    """

    provider: str                      # e.g. "strix"
    provider_version: str              # exact version tag Strix reported
    run_id: str                        # StrixRun.id as str
    target: str                        # the exact URL/host the finding is on
    vuln_class: VulnClass
    severity: Severity
    title: str
    evidence: Evidence
    confidence: float = 0.0            # 0.0..1.0
    cost_usd: float = 0.0              # LLM $ attributed to this finding
    runtime_ms: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def fingerprint(self) -> str:
        """Stable hash across re-runs — triage decisions survive.

        Uses (provider, vuln_class, target, title) deliberately. We
        do NOT include poc text or confidence, so retries that find
        the same issue on the same endpoint collapse to one fingerprint.
        """
        import hashlib

        raw = f"{self.provider}|{self.vuln_class}|{self.target}|{self.title}"
        return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:16]
