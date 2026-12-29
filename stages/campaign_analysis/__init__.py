"""[sidecar-ok: Phase 1 Strix integration — new `campaign_analysis` stage. Mirrors the shape of stages/artifact_analysis/ but dispatches `run`-type providers (Strix today, future peer DAST agents). The split is explicit per Decision A/B: per-blob providers stay in artifact_analysis; campaign-level autonomous runs land here. Extends stock Stage(ABC); no parallel registry. See docs/strix-cli-v1.8.md.]

The `campaign_analysis` stage — dispatches `run`-type AI providers
against campaign-level targets (URLs, repos, APIs).

Mirrors `stages/artifact_analysis/` in shape — provider auto-discovery
under `providers/`, one runner per provider — but the contract is
different:

| stages/artifact_analysis/ | stages/campaign_analysis/ |
|---|---|
| per-artifact (blob) scan | per-campaign autonomous run |
| seconds-to-minutes | minutes-to-hours |
| ArtifactFinding rows | ProviderFinding rows |
| ArtifactProvider.run(blob) | RunProvider.run(targets, scope, budget) |
| synchronous | async + resumable |

Phase 1 ships ONLY the scaffolding + stage shape + provider seam. The
Strix runner and the stage's live-dispatch logic land in Phase 3.
"""
