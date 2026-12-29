# strix-phase-1 + strix-phase-2 — Strix run-type provider scaffolding

> **Branch**: `kda/strix-phase-2` → `kda/main` (after `kda/fix-alembic` merges) · **9 commits**
>
> _PR body copied from `docs/pr-bodies/strix-phase-2.md`; the file is a design artifact, may be removed after merge._

Depends on `fix(alembic)` merging first. This branch is rebased onto it and relies on the new revision ids + the SQLModel annotation fix for `alembic` to load.

## Commit summary

| Commit | Scope |
|---|---|
| `90d276c` **strix(phase-1): schema + scaffolding + manifest for run-type provider** | `MarketplaceProviderType` enum, `MarketplacePack.provider_type/schema_version`, `StrixRun` +9 Decision-A cols, `ProviderFinding` dataclass + 16-char fingerprint, `stages/campaign_analysis/` scaffolding (RunProvider protocol, exit codes), `ai_loader` split into blob/run loaders, `AiConnection.is_local/price_source/price_effective_at`, `strix.manifest.json` with `provider_type=run`, Phase-1 merge revision joining 4 pre-collision heads, AI ledger guardrails migration. |
| `979ca40` **strix(phase-1): operator review patches** | Single-head trace fix, ledger guardrails tightening, safety shape to `pending_0_5`, `host.docker.internal:1337/v1` + `localhost:1337/v1` in AtomicChat default candidates, `max_tool_calls → max_turns`, manifest `scan_mode` default `standard`. |
| `aac0512` **strix(phase-2): config, scope, instruction, ignore, preflight** | `StrixRunConfig` dataclass with full field surface, `enforce_scope_or_raise` (`StrixScopeViolation(exit=5)`), `sanitize_instruction()` with 7 pattern families (control-char strip, length cap, `<untrusted>` wrap, scope-expansion detector), `.strixignore` reader, `check_free_ram()` preflight, `view_port` column + migration for Phase 4-08 `strix view` sidecar. 52 tests, zero deps required. |
| `739172c` **strix(phase-2.1): review fixes** | Credential handling redesigned — 3 narrow patterns (`credential_exfiltration` / `credential_widening` / `credential_external_source`) replace the blanket reject that broke Strix's own authenticated-scan path; added structured `StrixCredential` dataclass + `strix_credentials` on `StrixRunConfig`; added 7th family `prompt_injection_override`. `ignore.py → ignore_filter.py` (pre-mount copy filter, not a Strix flag). `preflight.py` non-Linux refuse-by-default + cgroup v2 headroom check. Scope test matrix (10 edge-case tests). `max_turns` deep default 500 → 300. |
| `5601d59` **strix(phase-2.2): scope = allowlist of target kinds** | `check_target` rewritten as explicit allowlist of 5 kinds (http/https, postman://, local path/OpenAPI, git@/ssh://, bare hostname/IP). Non-allowed schemes (`file://`, `gopher://`, `ftp://`, `data:`, `javascript:`, `ldap:`, `chrome://`) deny outright. 7 new allowed-kind tests. `docs/strix-smoke.md` Phase 3 entry contract filed. |
| `cd01c88` **strix(phase-2.3): bare IPv4/IPv6 target, CIDR-reject, higher-layer notes** | Added bare IPv4/IPv6 target tests (`_extract_host` learned to not chop IPv6 on the first colon). CIDR-as-target rejected with `ip_network`-validated detection. Docstring names deferred higher-layer checks: Kind 3 "path under sandbox src_dir" → Phase 3 runner; Kind 2 "lone postman:// companion" → `StrixRunConfig.build`. |
| `5bb8630` **docs(strix-smoke): file Phase 3 carry-forwards** | C1 — CIDR expansion in `cli_map.py` (CIDR as allowlist entry OK but target must be expanded to per-host `-t` args, cap at /24). C2 — credential rendering (`<credentials>` block in `--instruction-file`, not argv) + `.strixignore` pre-mount copy filter. |
| `9426448` **strix(phase-2.4): rebase onto fix(alembic)** | Phase 1 merge revision's `down_revision` tuple updated from 4 pre-collision names to the 2 post-fix heads (`f2a3b4c5d6e7`, `fcdba09f7d40`). `_detect_expected_heads()` extended to recognize the Phase 2 view_port chain and raise `UnknownBranchState` on unknown branches (fail-closed per Phase 2.4 review). |

## Verification

Py3.12 venv with deps installed, scratch postgres:16-alpine on 127.0.0.1:5499:

| Check | Expected | Observed |
|---|---|---|
| `alembic heads` | exactly **1 line** (one head) | ✅ `2eebd071892a (head)` |
| `alembic upgrade head` (singular, not `heads`) | runs the full DAG including merge + view_port | ✅ 11 migrations applied end-to-end |
| `alembic downgrade -1 && upgrade head` ×3 | 3× green | ✅ all 6 ops succeeded, back to `2eebd071892a` |
| phase-1 + phase-2 test suite | 105/105, 0 skipped | ✅ `Ran 105 tests in 1.101s / OK` |
| alembic revision graph test | 4/4 (no cycle, no dupe ids, head set == `{2eebd071892a}`, container_metrics citer pinned to `577d2f2c88a8`) | ✅ 4/4 pass |

`_detect_expected_heads()` uses fail-closed detection: unknown branch states raise `UnknownBranchState` rather than silently defaulting. A future regression to two heads on this branch will fail red, not green.

## Phase 3 scope (frozen, pending smoke doc completion)

- `stages/campaign_analysis/providers/strix_runner.py` — lifecycle (config → scope → cli_map → preflight → container → post-run parse → DB), no UI
- `shared/services/strix/cli_map.py` — pure config → argv; always `-n`, always explicit `-m <mode>`, always `--max-budget` (or omit on explicit unlimited), always `--no-open` for view invocation. CIDR expansion per C1.
- `shared/services/strix/progress.py` — reads `./strix_runs/<name>/`, the authoritative sink
- `shared/services/strix/audit.py` — hash-chained JSONL writer + `verify()`
- `shared/models/provider_finding.py` — SQLModel + `provider_findings` table + migration with fresh SHA-derived id (not one of the three reserved for `fix(alembic)`)
- Exit-code mapping: `0→0`, `2→1` (post-filter), `other→4`, scope violation `→5` (pre-launch), budget monitor `→3`
- Credential rendering: `<credentials>` block in `--instruction-file`, never in `--instruction` argv (acceptance test asserts not visible in `ps`)
- `.strixignore` → pre-mount copy filter (delete matching files from source copy before mount)

## Remaining gate

Supervised MAXTER smoke window — rows 2.2 + 3 of `docs/strix-smoke.md`: four exit codes, `./strix_runs/<name>/` tree, `strix view` streaming protocol (SSE/WS/poll), `--instruction-file` host-path semantics, `~/.strix/cli-config.json` schema + env-vs-config decision. Row 2.1 (version pin + flag surface) is complete: v1.7.1, every Phase 3 flag present, `strix view` confirmed live-or-finished.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
