"""[sidecar-ok: Phase 1 — shared types for `run`-type providers. Lives in the stage dir, not shared/services/, because the contract is campaign-stage-specific; shared/services is for cross-stage glue. Dataclasses only — no I/O here. See docs/strix-cli-v1.8.md.]

RunProvider contract + shared result dataclasses.

Every `run`-type provider (Strix today) implements this contract.
Providers are auto-discovered from `providers/__init__.py` so dropping
a new one in is zero-dispatch-code.

The contract is deliberately narrow — the stage holds the glue
(scope snapshot, audit log, ledger writes), and each provider is just
a strategy that takes resolved config and produces findings + a cost
report. This keeps providers testable with pure in-process fakes.
"""

from __future__ import annotations

import uuid
from abc import abstractmethod
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from shared.definitions.provider_finding import ProviderFinding


@dataclass(frozen=True, slots=True)
class RunTarget:
    """One entry in a RunRequest's target list.

    `kind` is informational — "url", "repo", "openapi", "postman",
    "domain", "ip", "local_path". The provider decides how to route it
    (Strix routes everything through `--target`). `scope_host` is the
    resolved network host the firewall should allow (Phase 6's
    DOCKER-USER rule reads this)."""

    kind: str
    value: str
    scope_host: str | None = None


@dataclass(frozen=True, slots=True)
class RunRequest:
    """Everything a run-provider needs to start."""

    run_id: uuid.UUID
    provider: str                          # e.g. "strix"
    targets: tuple[RunTarget, ...]
    instruction: str | None = None
    max_budget_usd: float = 0.0
    max_runtime_min: int = 120
    max_turns: int = 500
    # Hard scope allowlist of resolved hosts the run may reach.
    # Phase 6's firewall enforces this at the network layer regardless
    # of what the provider respects internally.
    scope_allowlist: tuple[str, ...] = field(default_factory=tuple)
    # Opt-in flags with safety-first defaults.
    enable_exploit_poc: bool = False
    mcp_allowlist: tuple[str, ...] = field(default_factory=tuple)
    # AiConnection row the provider uses for LLM calls. The provider
    # resolves + decrypts via shared.services.scan_resolve.try_decrypt.
    ai_connection_id: uuid.UUID | None = None


@dataclass(frozen=True, slots=True)
class CostReport:
    """What the provider spent, for the AiCall ledger.

    `cost_source` mirrors the field on AiCall: "provider_usage" when
    LiteLLM reported a real $ amount, "catalog" when computed from the
    AiConnection's per-mtok override, "unknown" when we couldn't price."""

    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    cost_source: str = "unknown"


@dataclass(frozen=True, slots=True)
class RunResult:
    """A complete run, normalized."""

    run_id: uuid.UUID
    exit_code: int
    findings: tuple[ProviderFinding, ...]
    cost: CostReport
    audit_log_path: str | None = None
    error: str = ""


@runtime_checkable
class RunProvider(Protocol):
    """A `run`-type provider.

    Providers MUST be independently constructable (no DB access in
    `__init__`) so the stage can hold them as singletons. `prepare`
    is called on the event loop; `run` can block for hours — the
    stage schedules it via its queue.
    """

    slug: str                  # matches MarketplacePack.slug
    provider_version: str      # reported into every finding's metadata

    @abstractmethod
    def prepare(self, request: RunRequest) -> None:
        """Validate the request + fail fast if a prereq is missing.

        Raises RunProviderError on bad config, missing image, etc.
        Never launches a container. Never spends tokens.
        """
        ...

    @abstractmethod
    def run(self, request: RunRequest) -> RunResult:
        """Execute the run. Blocking — callers dispatch via the queue."""
        ...


class RunProviderError(Exception):
    """A run couldn't start or couldn't finish. Carries an exit_code
    so the stage can map it to the deterministic exit codes in
    docs/strix-cli-v1.8.md: 0 clean, 1 findings, 2 config error,
    3 budget exceeded, 4 reliability failure, 5 scope violation."""

    def __init__(self, message: str, *, exit_code: int = 4):
        super().__init__(message)
        self.exit_code = exit_code


# Deterministic exit codes — exported so every caller references the
# same constants, no magic numbers scattered across the stage.
EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_CONFIG_ERROR = 2
EXIT_BUDGET_EXCEEDED = 3
EXIT_RELIABILITY_FAILURE = 4
EXIT_SCOPE_VIOLATION = 5
