# fix(alembic): resolve 3 colliding revision ids + unblock model import

> **Branch**: `kda/fix-alembic` → `kda/main` · **Single commit**: `310b021`
>
> _PR body copied from `docs/pr-bodies/fix-alembic.md`; the file is a design artifact, may be removed after merge._

## Problem

Three revision ids on `kda/main` each identified **two different migration files** with different `down_revision` parents, cycling the DAG. `alembic heads` returned `CycleDetected`, which blocked every downstream migration op for the whole fork.

| Colliding id | File A (older) | parent A | File B (newer) | parent B |
|---|---|---|---|---|
| `a6b7c8d9e0f1` | `marketplace_packs` (Dec 28) | `f5b6c7d8e9f0` | `scan_context_per_tool_command_overrides` (Dec 28) | `d2e3f4a5b6c7` |
| `c7d8e9f0a1b2` | `drop_per_row_cascades` (Nov 8) | `b6c7d8e9f0a1` | `scanner_marketplace_and_toggles` (Dec 28) | `a6b7c8d9e0f1` |
| `d2e3f4a5b6c7` | `binaries_sources_rerun` (Dec 27) | `c1d2e3f4a5b6` | `evidence_bundles` (Dec 28) | `d1e2f3c4d5e6` |

## Resolution table

Deterministic rules applied per the Phase 3 open: (citer-count → earlier-mtime → semantic chain).

| Pair | Retainer (kept id) | Reassigned to | New id |
|---|---|---|---|
| `a6b7c8d9e0f1` | marketplace_packs — body of scanner_marketplace_and_toggles states it "ADDS fields to marketplace_packs AND scan_contexts"; playbooks citer is Dec 28 marketplace work | scan_context_per_tool_command_overrides | **`fcdba09f7d40`** |
| `c7d8e9f0a1b2` | drop_per_row_cascades — 7 weeks older (Nov 8) + Nov 13 citer leaked_login_tripwires directly follows it | scanner_marketplace_and_toggles | **`577d2f2c88a8`** |
| `d2e3f4a5b6c7` | binaries_sources_rerun — one day older (Dec 27) + binaries_column_fixes citer is semantically the same subsystem | evidence_bundles | **`ec50a1582e69`** |

**Downstream citer repoint** (semantic override): `container_metrics_and_template_sources` was citing `c7d8e9f0a1b2`. It's Dec 28 marketplace-infra work (TEMPLATE_SOURCE packs, `artifact_provider_runs` columns), semantically aligned with scanner_marketplace, not drop_per_row_cascades. Repointed to `577d2f2c88a8`. Locked by `test_container_metrics_citer_repoint` so a future regeneration cannot silently undo it.

**Other downstream citers kept unchanged** (semantic fit matched the retainer):
- `playbooks → a6b7c8d9e0f1` (marketplace_packs)
- `leaked_login_tripwires → c7d8e9f0a1b2` (drop_per_row_cascades)
- `binaries_column_fixes → d2e3f4a5b6c7` (binaries_sources_rerun)
- `scanner_marketplace_and_toggles → a6b7c8d9e0f1` (marketplace_packs, retainer of pair 1)

## Companion fix — `shared/models/evidence_bundle.py:60`

Pre-existing fork bug masked by `CycleDetected`: `uploader_id: uuid.UUID = SQLField(ondelete="SET NULL")` — non-Optional + `SET NULL` fails at module import under SQLModel 0.0.26 (`RuntimeError: ondelete="SET NULL" requires nullable=True`). The cycle prevented alembic from reaching model metadata resolution, so this bug was hidden.

Fix: `uuid.UUID | None = SQLField(default=None, foreign_key="users.id", ondelete="SET NULL")` — matches the 4 other `SET NULL` FKs in the codebase.

**Annotation-only, no migration required.** The DDL in the same migration (`ec50a1582e69_evidence_bundles.py`) already specifies `nullable=True` on the column — the DB was always correct; only the SQLModel annotation disagreed. `SET NULL` was effectively broken at the model layer, not the DB.

## Verification

Py3.12 venv with deps installed (`sqlmodel alembic asyncpg psycopg2-binary aiosqlite httpx validators pydantic pydantic-settings cryptography redis regex structlog python-dotenv pyyaml fastapi sqlalchemy[asyncio] tenacity greenlet`), scratch postgres:16-alpine on 127.0.0.1:5499:

```
$ alembic heads
f2a3b4c5d6e7 (head)
fcdba09f7d40 (head)
# no cycle — two parallel pre-merge leaves, correct for kda/main

$ alembic upgrade heads                  # applies both branches, 10 ops
$ alembic downgrade f2a3b4c5d6e7@-1      # -1 step on ai-provider branch
$ alembic downgrade fcdba09f7d40@-1      # -1 step on scan-context branch
$ alembic upgrade heads                  # back to both heads
# 3× green across both branches
```

Real alembic graph test (`tests/services/test_alembic_revision_graph.py`): **4/4 pass**.
- `test_no_cycle_in_revision_graph` — invokes `ScriptDirectory.get_heads()` (the call that raises `CycleDetected` when the DAG is malformed; replaces the previous static grep-based test)
- `test_no_duplicate_revision_ids` — every `revision = "<id>"` appears in exactly one file
- `test_head_set_matches_expectation` — fail-closed `_detect_expected_heads()` raises `UnknownBranchState` on unknown branches rather than silently defaulting
- `test_container_metrics_citer_repoint` — asserts `container_metrics_and_template_sources` cites `577d2f2c88a8`

## Production migration notes

**No deployed DBs known to have stamped the three colliding ids** (dev/fork only based on operator's statement). Fresh DBs need nothing.

If any operator confirms a deployed instance did stamp an old id before upgrade, run these EXISTS-guarded one-shots before `alembic upgrade head`. Each `EXISTS` is a distinguishing schema fingerprint so the rename only applies to the DB that was actually stamped against the renamed file (not its retainer):

```sql
-- Pair 1: a6b7c8d9e0f1 was scan_context_per_tool_command_overrides
UPDATE alembic_version
   SET version_num = 'fcdba09f7d40'
 WHERE version_num = 'a6b7c8d9e0f1'
   AND EXISTS (
     SELECT 1 FROM information_schema.columns
      WHERE table_name = 'scan_contexts'
        AND column_name = 'per_tool_command_overrides'
   );

-- Pair 2: c7d8e9f0a1b2 was scanner_marketplace_and_toggles
UPDATE alembic_version
   SET version_num = '577d2f2c88a8'
 WHERE version_num = 'c7d8e9f0a1b2'
   AND EXISTS (
     SELECT 1 FROM information_schema.columns
      WHERE table_name = 'marketplace_packs'
        AND column_name = 'health_status'
   );

-- Pair 3: d2e3f4a5b6c7 was evidence_bundles
UPDATE alembic_version
   SET version_num = 'ec50a1582e69'
 WHERE version_num = 'd2e3f4a5b6c7'
   AND EXISTS (
     SELECT 1 FROM information_schema.tables
      WHERE table_name = 'evidence_bundles'
   );
```

## What this unblocks

- `alembic heads` returns cleanly on `kda/main` (two parallel heads, not a cycle).
- `kda/strix-phase-2` can now be rebased on this branch and run its migration round-trip (see the companion strix-phase-2 PR).
- Phase 3 of the Strix provider work no longer has the alembic cycle as a blocker.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
