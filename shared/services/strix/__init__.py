"""Strix integration — foundation layer (ticket 40).

Three pure components the stage/API wiring (ticket 40b) will build on:

- `config.strix_config_for(connection)` — AiConnection → Strix --config dict
- `adapter.strix_findings_to_vuln_rows(result)` — Strix JSON → Vulnerability dicts
- `service.StrixService` — subprocess wrapper with budget + run-dir handling

Keeping these pure (no scan context, no DB session threaded through the
subprocess) makes them straightforward to test without a running strix
binary or a live AiConnection.
"""

from shared.services.strix.adapter import (
    StrixFinding,
    StrixRunResult,
    strix_findings_to_vuln_rows,
)
from shared.services.strix.config import (
    MissingStrixCredentials,
    StrixConnection,
    strix_config_for,
    strix_llm_for,
)
from shared.services.strix.service import StrixInvocation, StrixService


__all__ = [
    "MissingStrixCredentials",
    "StrixConnection",
    "StrixFinding",
    "StrixInvocation",
    "StrixRunResult",
    "StrixService",
    "strix_config_for",
    "strix_findings_to_vuln_rows",
    "strix_llm_for",
]

__all__ = [
    "MissingStrixCredentials",
    "StrixFinding",
    "StrixRunResult",
    "StrixService",
    "strix_config_for",
    "strix_findings_to_vuln_rows",
    "strix_llm_for",
]
