"""[sidecar-ok: Phase 1 auto-discovery seam for `run`-type providers. Mirrors stages/artifact_analysis/providers/__init__.py exactly — hardcoded imports here, no magic. Strix (Phase 3) lands as the first row. Keeps the fork-map rule: one subclass per auto-discovered dir, no parallel registry.]

Provider registry for the `campaign_analysis` stage.

Follows the same shape as `stages/artifact_analysis/providers/` —
hardcoded imports, no decorator-based magic, so a grep for the slug
name lands you at the file. New provider = one new import here + one
module next to it.

Phase 1 ships this empty on purpose: the Strix provider lands with
Phase 3 (runner module). This file exists so the auto-discovery seam
(and its guard marker) is in place before Phase 3 adds code, and so
test infrastructure can import from this path without failing today.
"""

from __future__ import annotations


# Phase 3 will add:
#   from stages.campaign_analysis.providers.strix_runner import StrixRunProvider
#   PROVIDERS: tuple = (StrixRunProvider,)
# Until then the tuple is empty and the stage's `discover_providers`
# helper returns () cleanly — the stage won't dispatch anything, which
# is correct for a Phase-1-only install.

PROVIDERS: tuple = ()


def discover_providers() -> tuple:
    """Return the provider classes this worker ships with.

    Thin indirection so tests + the stage can swap in a fake registry
    (via monkeypatch) without rewriting module state.
    """

    return PROVIDERS
