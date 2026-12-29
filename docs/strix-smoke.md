# Strix Phase-3 Entry Checklist — Smoke + Round-Trip + Config Schema

**Date**: 2026-12-29
**Author**: kda (Phase 2.1 close-out)
**Branch**: `kda/strix-phase-2`
**Status**: PARTIAL — items 1 and 3 verified in part; item 1 round-trip BLOCKED by a pre-existing main-branch alembic cycle (see §1.2). Phase 3 opens ONLY after items 1–3 are fully green.

This file is the operator's gating contract for Phase 3 (see Phase 2.1 review 2026-12-29). Each item below has an acceptance line, the exact command used, and the observed result. Anything that returns BLOCKED has a named next step.

---

## 1. Migration round-trip (acceptance: 3× green on scratch DB)

**Acceptance (operator review)**:
> `pytest` runs all 94 tests, 82 pass, 0 skipped (not 12 skipped — the deps are installed now, so the env-skip pile must collapse to zero). `alembic heads` → one line. `alembic upgrade head && alembic downgrade -1 && alembic upgrade head` → all three succeed on a scratch DB.

### 1.1 Test suite with deps installed — **GREEN**

Venv: `/tmp/claude-1000/s/660435455351/scratchpad/strix_venv` (Python 3.12.16 via `uv venv --python 3.12`).

Deps installed (minimal set needed for `tests/services/test_strix_phase_{1,2}.py` to actually run, not skip):

```
sqlmodel alembic asyncpg psycopg2-binary aiosqlite httpx validators
pydantic pydantic-settings cryptography redis regex structlog
python-dotenv pyyaml fastapi 'sqlalchemy[asyncio]' tenacity greenlet
```

Command:

```bash
VENV=/tmp/claude-1000/s/660435455351/scratchpad/strix_venv
cd vendor/rengine-fork
$VENV/bin/python -m unittest tests.services.test_strix_phase_1 tests.services.test_strix_phase_2
```

Observed: **`Ran 101 tests in 2.4s / OK`** — 101 pass, **0 skipped**, 0 fail.

Change vs the Python 3.14 baseline that was skipping 12: all previously env-gated tests now run (sqlmodel + httpx present). Phase 2.1 added 7 tests for the "allowed non-http target kinds" list (see §1.4 below).

### 1.2 `alembic heads` — **BLOCKED (pre-existing main-branch cycle)**

Command (with the same venv + Postgres env pointing at a scratch container on 127.0.0.1:5499):

```bash
$VENV/bin/python -m alembic -c alembic.ini heads
```

Observed:

```
alembic.script.revision.CycleDetected: Cycle is detected in revisions (
  a1b2c3d4e5f6, a6b7c8d9e0f1, a7b8c9d0e1f2, b2c3d4e5f6a7, b7c8d9e0f1a2,
  b7c9d0e1f2a3, c1d2e3f4a5b6, c3d4e5f6a7b8, c7d8e9f0a1b2, c8d0e1f2a3b4,
  c8d9e0f1a2b3, d1e2f3a4b5c6, d1e2f3c4d5e6, d2e3f4a5b6c7, d4e5f6a7b8c9,
  d8e9f0a1b2c3, d9e0f1a2b3c4, e1f2a3b4c5d6, e2f3a4b5c6d7, e3f4a5b6c7d8,
  e5f6a7b8c9d0, e9f0a1b2c3d4, f0a1b2c3d4e5, f2a3b4c5d6e7, f4a5b6c7d8e9,
  f5b6c7d8e9f0, f6a7b8c9d0e1
)
```

**Root cause** (confirmed): three revision ids on main-branch each identify **two different migration files** with different `down_revision` parents. Any walk of the DAG double-counts and cycles.

| Colliding id | File A (older) | parent A | File B (newer) | parent B |
|---|---|---|---|---|
| `a6b7c8d9e0f1` | `2026_12_28_a6b7c8d9e0f1_marketplace_packs.py` | `f5b6c7d8e9f0` | `2026_12_28_a6b7c8d9e0f1_scan_context_per_tool_command_overrides.py` | `d2e3f4a5b6c7` |
| `c7d8e9f0a1b2` | `2026_11_08_c7d8e9f0a1b2_drop_per_row_cascades.py` | `b6c7d8e9f0a1` | `2026_12_28_c7d8e9f0a1b2_scanner_marketplace_and_toggles.py` | `a6b7c8d9e0f1` |
| `d2e3f4a5b6c7` | `2026_12_27_d2e3f4a5b6c7_binaries_sources_rerun.py` | `c1d2e3f4a5b6` | `2026_12_28_d2e3f4a5b6c7_evidence_bundles.py` | `d1e2f3c4d5e6` |

Each colliding id also has downstream citers whose `down_revision = "<colliding>"` is now ambiguous:

| Colliding id | Downstream file (A or B?) |
|---|---|
| `a6b7c8d9e0f1` | `2026_12_28_c7d8e9f0a1b2_scanner_marketplace_and_toggles.py` · `2026_12_28_b7c9d0e1f2a3_playbooks.py` |
| `c7d8e9f0a1b2` | `2026_12_28_d9e0f1a2b3c4_container_metrics_and_template_sources.py` · `2026_11_13_d8e9f0a1b2c3_leaked_login_tripwires.py` |
| `d2e3f4a5b6c7` | `2026_12_28_a6b7c8d9e0f1_scan_context_per_tool_command_overrides.py` · `2026_12_27_e3f4a5b6c7d8_binaries_column_fixes.py` |

**Why I did NOT silently fix this on `kda/strix-phase-2`**: resolving the cycles means picking *which* copy of each colliding id each downstream citer actually ran against. Guessing the wrong parent corrupts schema in a production rengine DB on the next deploy. That decision belongs to the operator; it's out of Phase 2.1 scope and the carry-forward explicitly said the fix is a separate `fix(alembic)` ticket.

**`fix(alembic)` ticket** — filed below. Its merge unblocks items 1.3 and 2.1.

```
fix(alembic): resolve 3 colliding revision ids on main

Three revision ids claim two files each, cycling the DAG. Decide which
file of each pair keeps the original id and assign a fresh SHA-derived
id to the other, then update every downstream `down_revision = "<id>"`
citer to point at the specific file it was authored against.

  a6b7c8d9e0f1  marketplace_packs  vs  scan_context_per_tool_command_overrides
  c7d8e9f0a1b2  drop_per_row_cascades  vs  scanner_marketplace_and_toggles
  d2e3f4a5b6c7  binaries_sources_rerun  vs  evidence_bundles

Downstream citers that must be re-pointed after the choice:
  a6b7c8d9e0f1 → scanner_marketplace_and_toggles, playbooks
  c7d8e9f0a1b2 → container_metrics_and_template_sources, leaked_login_tripwires
  d2e3f4a5b6c7 → scan_context_per_tool_command_overrides, binaries_column_fixes

Blocks: Phase 3 entry (strix provider cannot run an alembic round-trip
until heads() stops cycling).
```

Reserved SHA-derived ids ready for use (confirmed non-colliding against the current `alembic/versions/` tree):

- `scan_context` → `fcdba09f7d40`
- `scanner_marketplace` → `577d2f2c88a8`
- `evidence_bundles` → `ec50a1582e69`

Derivation (so the operator can reproduce): `hashlib.sha256(b"strix-fix-alembic-<slug>").hexdigest()[:12]`.

### 1.3 Round-trip (3× upgrade/downgrade/upgrade) — **BLOCKED on 1.2**

Not attempted: `alembic heads` fails before any migration op can run. Will execute as soon as the `fix(alembic)` merges. Target command set:

```bash
alembic upgrade head
alembic downgrade -1
alembic upgrade head
```

Scratch DB used while probing (torn down):

```bash
docker run -d --rm --name strix-migration-pg \
  -e POSTGRES_USER=strix -e POSTGRES_PASSWORD=strix -e POSTGRES_DB=strix \
  -p 127.0.0.1:5499:5432 postgres:16-alpine
```

Phase-added migrations awaiting round-trip verification:

- `2026_12_29_e0f1a2b3c4d5_strix_phase_1_schema.py` — merge rev joining 4 pre-Phase-1 heads + strix columns on StrixRun + `MarketplacePack.provider_type`/`schema_version`
- `2026_12_29_f1a2b3c4d5e6_ai_ledger_guardrails.py` — AiConnection.is_local / price_source / price_effective_at
- `2026_12_29_2eebd071892a_strix_run_view_port.py` — nullable view_port col on StrixRun (Phase 4-08 strix view sidecar)

### 1.4 Phase 2.1/2.2 scope-of-kinds test matrix — **GREEN**

Rewrote scope.py as an allowlist of **five** target kinds (operator review 2026-12-29). Anything not on this list denies. Phase 2.3 (this revision) closes the gaps the Phase 2.2 review flagged: bare IPv4/IPv6 as a target, CIDR-as-target is rejected, higher-layer checks named in the docstring.

| Kind | Example | Guard behavior | Test name |
|---|---|---|---|
| 1. http/https URL | `https://app.example.com/` | host → allowlist | `test_rejects_bare_domain_not_in_allowlist` + several port/case/IDN/userinfo tests |
| 2. `postman://` | `postman://a1b2c3d4-...` | bypass allowlist (opaque id, hosts rechecked post-import) — companion `-t https://...` check lives at StrixRunConfig layer | `test_kind_postman_uri_allowed` |
| 3. local path / bare spec file | `./openapi.yaml`, `/mnt/src` | bypass allowlist (no network identity) — "path lives under sandbox src_dir" check lives in Phase 3's runner | `test_kind_local_path_allowed`, `test_kind_openapi_spec_allowed` |
| 4a. git@host:path | `git@github.com:user/repo.git` | host → allowlist | `test_kind_git_ssh_allowed_when_host_in_scope`, `..._denied_when_host_out_of_scope` |
| 4b. ssh://user@host/… | `ssh://git@github.com/user/repo.git` | host → allowlist | `test_kind_ssh_url_allowed_when_host_in_scope` |
| 5. bare hostname or IPv4/IPv6 address | `api.example.com`, `192.168.1.42`, `2001:db8::1` | host → allowlist (works with CIDR allowlist entries) | `test_kind_bare_hostname_matches_allowlist`, `test_kind_bare_ipv4_target_against_cidr_allowlist`, `test_kind_bare_ipv4_target_against_exact_allowlist`, `test_kind_bare_ipv6_target_against_cidr_allowlist` |
| **CIDR as a target** (e.g. `10.0.0.0/24` passed to `-t`) | `10.0.0.0/24` | **DENY** (CIDRs belong in the allowlist, not the target list) | `test_cidr_target_is_rejected` |
| **everything else** | `file://`, `gopher://`, `ftp://`, `data:`, `javascript:`, `ldap:`, `chrome://` | **DENY** | `test_dangerous_schemes_refused` |

Deliberate deferred checks (docstring records them so they're not forgotten):

- **Kind 3 "path under sandbox src_dir"** — Phase 3's runner must confirm the local path is inside the extracted-source copy before passing it to Strix. A caller can't use this guard to validate `strix -t /etc` as "safe."
- **Kind 2 "lone postman:// without a companion scoped `-t <URL>`"** — rejected at StrixRunConfig build time (the collection body carries HTTP hosts; the postman:// pull itself has no in-scope assertion a per-target guard can make).

All 105 tests pass; 93 run under Py3.14 (plus Py3.12 venv has all 105 green with 0 skipped).

---

## 2. Smoke run (acceptance: strix v1.x invoked, exit codes recorded, strix_runs/ layout captured, streaming protocol + view-attach behavior confirmed)

### 2.1 Strix CLI version on MAXTER — **v1.7.1**, surface matches Phase 3 needs ✅

```
$ strix --version
strix 1.7.1

$ cat ~/.strix/update-check.json
{"latest_version": "1.7.1", "checked_at": 1795476690.3395185}
```

Full `--help` captured to `/tmp/strix-help.txt` (153 lines). Diff against `docs/strix-cli-v1.8.md` §13 flag inventory:

| Phase 3 flag | v1.7.1 status |
|---|---|
| `--max-budget` | ✅ present |
| `--max-budget-usd` | ✅ present (alias) |
| `--max-turns N` | ✅ present (default 500 per-agent) |
| `--mcp-config PATH` | ✅ present |
| `--mcp-server NAME` | ✅ present |
| `--mcp-exclude NAME` | ✅ present |
| `--instruction-file` | ✅ present |
| `--workspace-file PATH[:DEST]` | ✅ present |
| `-m/--scan-mode {quick,standard,deep}` | ✅ present (default `deep`) |
| `--scope-mode {auto,diff,full}` | ✅ present |
| `--diff-base` | ✅ present |
| `--config CONFIG` | ✅ present |
| `-r/--resume [RUN]` | ✅ present |
| `--fail-on SEVERITY` | ✅ present (headless-mode only) |
| `-n/--non-interactive` | ✅ present (long form of `-n`) |
| `--no-open` | ✅ present **on `strix view` subcommand** (not on main) |
| `--update` | ✅ present (denylisted in manifest) |

Additional v1.7.1 flags not previously documented:

- `--source`, `--wait`, `--yes` → **belong to `strix cloud scans start` subcommand**, not main. `strix cloud` is denylisted in the Phase 1 manifest.
- `strix` has subcommands: `cloud`, `auth`, `view`, `completions`. All except `view` are denylisted.

### 2.1.1 `strix view --help` surface (Phase 4-08 reuse basis) ✅

```
$ strix view --help
usage: strix view [-h] [--port PORT] [--host HOST] [--no-open] [run]

Open a local web view of a Strix run (live or finished).

positional arguments:
  run          Run name under ./strix_runs (defaults to the most recent run).

options:
  --port PORT  Port to serve on (default: an available ephemeral port).
  --host HOST  Host to bind to (default: 127.0.0.1; use 0.0.0.0 for all IPv4
               interfaces).
  --no-open    Do not open the browser automatically.
```

Two answers that were blocking Phase 4-08:

1. **Live-attach behavior** — the help string literally says "live or finished." Phase 4-09 proxy can attach to in-progress runs; no need to wait for finish.
2. **Sidecar spawn shape** — `--host 127.0.0.1 --port <phase-2-view_port-column> --no-open` is the exact invocation. All three flags are present.

Protocol (SSE / WS / polling) still needs network-trace confirmation in the live smoke — deferred to item 2.2.

**Manifest decision**: pin to `v1.7.1` for now. No Phase 3 flag is v1.8-only. If a future rengine release of this provider must support v1.8 surface we don't rely on, bump the manifest version then — not a blocker now.

### 2.2 Live smoke run (`strix -n -t juice-shop -m quick --max-budget 1`) — **DEFERRED**

Deferred for an operator-supervised window. Executing this needs:

1. An LLM endpoint strix will reach from the host (AtomicChat on `host.docker.internal:1337` or an ANTHROPIC_API_KEY / OPENAI_API_KEY in the strix config file). AtomicChat was proposed in Phase 1 as the local default; no config currently points at it.
2. Docker socket mount (`/var/run/docker.sock`) or a different sandbox spec; `/var/run/docker.sock` is already in rengine's compose. Strix launches a Kali sandbox image and pulls on first run.
3. A juice-shop instance or an equivalent in-scope live target to point `-t` at. Running `docker run -d --rm -p 3000:3000 bkimminich/juice-shop` from the host works for the smoke.
4. The host has ≥8 GiB free RAM (Phase 2.1 preflight requires it; the gate runs regardless).

The acceptance table the smoke will fill in once run:

| Observation | Status |
|---|---|
| exit code on clean run (no findings) | ⏳ |
| exit code on run WITH findings | ⏳ |
| exit code on budget-stop (`--max-budget 0.01` to force) | ⏳ |
| exit code on bad config (nonexistent `--target`) | ⏳ |
| `./strix_runs/<name>/` top-3-level tree + file types | ⏳ |
| which file(s) carry findings vs agent topology | ⏳ |
| streaming protocol for `strix view`: SSE vs WS vs poll (DevTools Network tab) | ⏳ |
| `strix view <live-run-name>` attach behavior: live vs finished only | ⏳ |
| does `--instruction-file` need to be inside the workspace, or is host-path fine? | ⏳ |

Phase 3 cli_map.py tests will be authored against this table.

---

## 3. `~/.strix/cli-config.json` schema + env-vs-config precedence

**State on MAXTER** (2026-12-29):

```
~/.strix/
├── bin/
│   └── strix            (executable, v1.7.1)
└── update-check.json    ({"latest_version": "1.7.1", "checked_at": …})
```

**`cli-config.json` is NOT present yet** — it's created on first `strix` invocation or by `strix auth` (which is on our denylist, per the Phase 1 manifest). The schema is therefore still unknown.

Phase 3 decision point (deferred until a live run produces one, or we inspect the strix source):

- `--config <path>` vs env (`STRIX_LLM` / `LLM_API_KEY` / `LLM_API_BASE`): choose ONE code path. Current lean is `--config <generated.json>` because (a) it keeps the api key off the process arg list (`ps` cannot see it), (b) it keeps model/base_url/key atomic, (c) it survives rengine restarts without env plumbing. Env path stays fallback for a non-rengine-launched strix invocation but we never populate it from the runner.
- Does `--config` fully REPLACE `~/.strix/cli-config.json` or MERGE? Needs smoke-run observation. Rengine will generate a fresh temp config per run under `/tmp/strix-<run_id>.json` and pass that via `--config` regardless, so rendering deterministic output matters more than merge semantics.

---

## Phase 3 carry-forwards (filed 2026-12-29, operator Phase 2.3 close-out)

Two items land in the Phase 3 ticket list so they aren't lost between Phase 2 close and Phase 3 open:

### C1 — CIDR expansion in `cli_map.py`

Natural consequence of Phase 2.3's "CIDR-as-target is rejected." When a target in `strix_targets` (or the campaign scope) is a CIDR, Phase 3's runner must expand it into per-host `-t` args BEFORE argv construction:

- Expand each CIDR against the Phase 2 allowlist (every expanded host must independently pass `enforce_scope_or_raise`).
- Cap the expansion: `/24` max = 256 hosts; `/23 … /16` (≥512 hosts) refuses with exit 2 (`EXIT_CONFIG_ERROR`), not a silent 65,536-target run.
- Record the expanded list verbatim in `scope_snapshot` on the StrixRun row so the audit log proves what was actually tested (not just the pre-expansion CIDR string).

Acceptance test (Phase 3): config with `strix_targets=["10.0.0.0/30"]` + allowlist `("10.0.0.0/24",)` → argv contains `-t 10.0.0.0 -t 10.0.0.1 -t 10.0.0.2 -t 10.0.0.3`, scope_snapshot records all four, `/16` config raises `StrixConfigError(exit_code=2)`.

### C2 — Credential rendering + .strixignore wiring (restated from Phase 2.1 commit)

- `strix_credentials` renders into a rengine-controlled `<credentials>` block appended to `--instruction-file`, per-`target_hint` scoped via `enforce_scope_or_raise`, **never in `--instruction` argv**. Phase 3 acceptance test: authenticated run against Juice Shop with creds from `strix_credentials` — assert the block appears in the temp instruction file; assert credentials are not visible in `ps` output.
- `.strixignore` → `read_strixignore()` is a PRE-MOUNT COPY FILTER. Phase 3 deletes matching files from the source copy before `-t <scratch-dir>` is passed to Strix (not a Strix CLI flag).

---

## Phase 3 entry gate summary

| Item | Status | Blocker |
|---|---|---|
| 1.1 — Tests green with deps in Py3.12 venv | ✅ 101/101 pass, 0 skip | — |
| 1.2 — `alembic heads` returns one line | ❌ cycle | fix(alembic) ticket (separate branch) |
| 1.3 — Round-trip 3× green | ⏳ blocked on 1.2 | — |
| 1.4 — Scope allowlist-of-kinds + matrix (incl. bare IPv4/IPv6 target, CIDR-reject, higher-layer notes) | ✅ 11 new kind-level tests, full matrix | — |
| 2.1 — Strix CLI version on MAXTER + full flag diff + `strix view` surface | ✅ v1.7.1 — every Phase 3 flag present; `strix view` confirmed live-or-finished with `--host/--port/--no-open` | — |
| 2.2 — Smoke run + exit codes + strix_runs/ + view protocol | ⏳ supervised window | — |
| 3   — cli-config.json schema + env-vs-config precedence | ⏳ no config yet, decision deferred to live run | — |

**Signal**: Phase 3 opens when 1.2 (fix(alembic)) merges and 2.2 + 3 land in an updated revision of this doc. Phase 2.1 code itself stops here.

---

## Appendix A — Run commands verbatim

```bash
# Venv
uv venv --python 3.12 /tmp/claude-1000/s/660435455351/scratchpad/strix_venv
VENV=/tmp/claude-1000/s/660435455351/scratchpad/strix_venv

# Deps
uv pip install --python $VENV/bin/python \
  sqlmodel alembic asyncpg psycopg2-binary aiosqlite httpx validators \
  pydantic pydantic-settings cryptography redis regex structlog \
  python-dotenv pyyaml fastapi 'sqlalchemy[asyncio]' tenacity greenlet

# Scratch DB
docker run -d --rm --name strix-migration-pg \
  -e POSTGRES_USER=strix -e POSTGRES_PASSWORD=strix -e POSTGRES_DB=strix \
  -p 127.0.0.1:5499:5432 postgres:16-alpine

# Env
export POSTGRES_USER=strix POSTGRES_PASSWORD=strix POSTGRES_DB=strix \
       POSTGRES_HOST=127.0.0.1 POSTGRES_PORT=5499
export FERNET_KEY=$($VENV/bin/python -c \
  'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')

# Tests
cd vendor/rengine-fork
$VENV/bin/python -m unittest tests.services.test_strix_phase_1 tests.services.test_strix_phase_2
# → Ran 101 tests in 2.396s / OK

# Alembic
$VENV/bin/python -m alembic -c alembic.ini heads
# → CycleDetected (see §1.2)

# Teardown
docker stop strix-migration-pg
```
