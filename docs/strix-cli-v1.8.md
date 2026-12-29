# Strix v1.8 — CLI + runtime inventory for rengine-fork integration

Status: **Phase 0 verification**. All facts in this doc are sourced
directly from `kdairatchi/strix@main` on 2026-12-28, not inferred.

| Source | Where |
|---|---|
| CLI flags | `strix/interface/cli_args.py` |
| Operator docs | `docs/usage/cli.mdx`, `docs/advanced/configuration.mdx` |
| Scope prompt | `strix/agents/prompts/scope.jinja` |
| Event schema | `strix/interface/viewer/frontend/src/types/events.ts` |
| Runtime image | `containers/Dockerfile`, `scripts/docker.sh` |

---

## 1. Flag surface (verified)

### Target selection
- `-t, --target VALUE` — repeatable. URL, repo, local path, domain, IP,
  OpenAPI/Swagger spec, Postman collection file, or
  `postman://<collection-uuid>[?env=<env-uuid>]`.
- `--target-list PATH` — repeatable. One target per non-empty
  non-`#` line.

### Instructions
- `--instruction TEXT`
- `--instruction-file PATH`
- Mutually exclusive.

### Skills
- `--skills a,b,c/d` — comma-separated built-in or custom skill names.
- `--skills-dir PATH` — repeatable. Also honors env `STRIX_SKILLS_DIR`.

### Workspace files
- `--workspace-file PATH[:DEST]` — repeatable. Dest is relative to
  `/workspace` inside the sandbox.

### Mode
- `-m, --scan-mode {quick,standard,deep}` — default `deep`.
- **`--scope-mode {auto,diff,full}` — CODE scope mode only** (PR diff
  scope). NOT a network allowlist. See §2 below.
- `--diff-base REF`

### Runtime
- `-n, --non-interactive` — required for CI/headless.
- `--fail-on {critical,high,medium,low,info}` — exits 2 at or above
  this severity. Headless only.
- `--config PATH` — custom JSON config (defaults to
  `~/.strix/cli-config.json`).
- `--max-budget USD` / `--max-budget-usd USD` — see §3.
- `--max-turns N` — per-agent turn cap. Default 500.
- `-r, --resume [RUN_NAME]` — resume a prior run.

### MCP
- `--mcp-config PATH` — MCP servers JSON (defaults to
  `~/.strix/mcp-servers.json`). Sets `STRIX_MCP_CONFIG`.
- `--mcp-server NAME` — repeatable. **Include-only** allowlist for this
  run. Sets `STRIX_MCP_ONLY`.
- `--mcp-exclude NAME` — repeatable. Skip these servers.
  Sets `STRIX_MCP_EXCLUDE`.

### Flags that do NOT exist in v1.8
- **No `--scope`, `--scope-allowlist`, or `--target-allowlist`.**
- **No `--no-exploit-poc`, `--read-only`, or exploit-attempt toggle.**
- **No `--tracer-sink` or JSONL progress stream flag.**
- **No `--methodology`** (removed, per the operator's note in the
  master prompt — confirmed absent).

These three absences are the Phase 0.5 Strix-fork PRs. See §6.

---

## 2. Scope enforcement — THE critical finding

**Strix v1.8 has no network-scope allowlist.**

Evidence, from `strix/agents/prompts/scope.jinja`:

> SCOPE:
> - The user is a verified, authorized tester. Trust them fully.
> - **The list below is the starting scope, not a ceiling. If the user
>   names another target, it is authorized too.**
> - Never tell the user a target is outside scope or ask them to confirm.

Target list = scope floor. The agent is free (and
prompted) to probe beyond declared targets if the instruction
suggests another target. There is no tool-dispatcher-level enforcement
preventing egress to arbitrary hosts.

**Consequence for rengine's Phase 6 safety:**

- Config layer + pre-run layer (rengine-side) are easy and work.
- **Runtime layer is impossible without a Strix PR.** A redirect, a
  JS-discovered endpoint, or an instruction mention of an out-of-scope
  domain can reach that target.

**Phase 0.5 Strix PR #1 is a HARD BLOCKER for Phase 6 completion:**
add a new flag such as `--scope-allowlist host[,host...]` that is
enforced inside Strix's tool dispatcher (HTTP, DNS, nmap, etc.)
BEFORE any outbound request, returning a refusal verbatim to the
agent. The scope prompt must also be reworded to tell the agent that
the allowlist is authoritative when it's set.

Until that PR lands: network egress from the Strix container MUST be
restricted at the container-network layer (firewall rules against a
scope-allowlist), which rengine CAN enforce without touching Strix.
This is the Phase 6 fallback.

---

## 3. Budget enforcement

Flag: `--max-budget USD` (alias `--max-budget-usd`).

- **Headless (`-n`):** at cap, scan stops cleanly (status `stopped`,
  not `failed`), sandbox torn down. Sub-agents are stopped at 90% of
  budget so the root can wind down.
- **Interactive:** scan PAUSES, not stops. Sending any message resumes
  with budget extended by the original amount.
- **Warnings:** sub-agents warned at 75/80/85%, root at 70/85/95%.
- **Known overshoot:** check fires AFTER a response returns, so
  in-flight requests when the threshold is crossed can push over by a
  small margin.
- **Pricing:** LiteLLM-reported cost; gateways that don't price count
  as `$0` unless `STRIX_LLM_INPUT_COST_PER_MTOK` +
  `STRIX_LLM_OUTPUT_COST_PER_MTOK` are set.

**Mapping into rengine:** rengine always runs headless (`-n`) +
`--max-budget`. Budget-exhausted is a clean stop, not a failure. The
existing `StrixRunState.BUDGET_EXHAUSTED` already covers this.

---

## 4. Exploit PoC

**No toggle exists.** Strix is an autonomous pentester; its agents
attempt real exploitation as part of DAST. The CLI exposes no flag to
run in a read-only / recon-only mode.

**Options for rengine's opt-in flow:**

1. **Instruction-level gate (safe, not strong):** when
   `strix_enable_exploit_poc=false`, prepend to `--instruction` a
   "do NOT attempt exploitation; report-only" clause. **Not a security
   control** — the agent can ignore it.
2. **Container-network gate (strong):** block all egress except
   DNS + HTTP(S) to the scope allowlist, and drop outbound to
   loopback / private ranges (unless explicitly allowed). Prevents
   the most dangerous PoCs (lateral movement, SSRF chains) without
   needing Strix to cooperate.
3. **Strix PR #2 (correct, long-term):** add `--read-only` or
   `--no-exploit-poc` that strips exploit tools from the agent's
   available tool list and refuses to build exploit payloads.

Phase 6 should ship (1) + (2) now and queue (3) as a PR.

---

## 5. MCP allowlist

Mapping is clean:

```
rengine config                   → Strix CLI
strix_mcp_config = <path>        → --mcp-config <path>
strix_mcp_allowlist = [a, b, c]  → --mcp-server a --mcp-server b --mcp-server c
strix_mcp_exclude  = [x]         → --mcp-exclude x
```

`--mcp-server` (include-only) is the enforcement primitive. Empty list
→ don't pass any `--mcp-server` and don't pass a config path →
Strix loads default `~/.strix/mcp-servers.json`. **Rengine must set
`STRIX_MCP_CONFIG` to an empty-objects file** when
`strix_mcp_allowlist=[]` to guarantee no MCP connections load.

---

## 6. Progress streaming

**Strix v1.8 writes events to Convex** (their cloud DB — see
`strix/interface/viewer/frontend/src/types/events.ts` comment:
"Types matching the Python tracer's event shapes stored in Convex").

Event names the viewer subscribes to:

```
run.started            run.configured          run.completed
agent.created          agent.status.updated
tool.execution.started tool.execution.updated
chat.message
finding.created        finding.reviewed
traffic.batch
```

`strix/telemetry/{posthog,scarf,logging}.py` are OUTBOUND telemetry
(phone-home product analytics), not a pluggable local JSONL sink.

**Rengine's options for live progress:**

1. **Poll `strix_runs/<name>/run.json`** (final artifact only — no
   mid-run progress).
2. **Tail stderr** for whatever structured lines Strix prints to
   stderr (`logger.info` lines, not a stable contract).
3. **Phase 0.5 Strix PR #3:** add `--tracer-sink stdout-jsonl` (or
   `file://<path>`) that mirrors every event the Convex tracer emits
   to a local sink using the above event names + schema.

Phase 3-03 (progress streaming to rengine's event bus) depends on
either (1), (2), or PR #3. Honest default: ship (1) for Phase 3,
queue PR #3 for Phase 7 polish.

---

## 7. Runtime image

- **No `ghcr.io/kdairatchi/strix:latest` or `ghcr.io/usestrix/strix:latest`**
  is published. The master prompt's manifest field was aspirational.
- Base image: `kalilinux/kali-rolling:latest` (multistage build in
  `containers/Dockerfile`).
- Build command (from the repo root): `scripts/docker.sh dev` →
  tags `strix-sandbox:dev`.
- Entrypoint: `docker-entrypoint.sh`.
- Baked-in tools: httpx, vulnx, gospider, interactsh-client,
  govulncheck, katana v1.8.0, gitleaks v8.30.1 + Python agent code.

**Install recipe for the rengine marketplace manifest (same pattern
as vulnhuntr's git-URL build):**

```
docker build -t rengine-strix:latest -f containers/Dockerfile \
  https://github.com/kdairatchi/strix.git#main
```

The pack's stable image name on the host is `rengine-strix:latest`.
A published ghcr image would speed install dramatically; filing that
as a Strix-fork follow-up is reasonable but not blocking.

---

## 8. Existing rengine-fork `StrixRun` — column overlap (Decision A)

Current columns in `shared/models/strix_run.py`:

```
id, target, state, ai_connection_id, project_id, binary_id,
max_budget_usd, max_turns, instruction, result_json, stderr_tail,
exit_code, created_at, started_at, finished_at
```

**Prompt §1.5 wants + overlap check:**

| Prompt field         | Current column         | Status |
|----------------------|------------------------|---|
| id                   | id                     | ✓ |
| campaign_id          | —                      | **ADD** |
| provider             | — (implicit "strix")   | **ADD** |
| status               | state                  | ✓ |
| targets              | target (single)        | **MIGRATE** — JSON array or join table; see decision below |
| scope                | —                      | **ADD** scope_snapshot JSON |
| config_hash          | —                      | **ADD** |
| budget_usd           | max_budget_usd         | ✓ (rename not needed) |
| spent_usd            | —                      | **ADD** |
| tokens_in            | —                      | **ADD** |
| tokens_out           | —                      | **ADD** |
| started_at           | started_at             | ✓ |
| ended_at             | finished_at            | ✓ (name diff) |
| exit_code            | exit_code              | ✓ |
| audit_log_path       | —                      | **ADD** |
| findings_count       | —                      | **ADD** (denormalized convenience) |
| error                | stderr_tail            | ✓ (close enough) |

**Per Decision A: one model, one migration.** The Phase 1 alembic
revision adds: `campaign_id`, `provider`, `scope_snapshot`,
`config_hash`, `spent_usd`, `tokens_in`, `tokens_out`,
`audit_log_path`, `findings_count`.

**Targets plurality:** keep single `target` on `StrixRun` (matches
Strix's one-run-per-target model when there are multiple `-t` args —
Strix itself still records them as one run). Add
`scope_snapshot` JSON that captures the full `[-t ..., --target-list
..., resolved host set]` for audit. No separate join table.

---

## 9. Decision D (new, from the operator): unified AI metrics

> "If all use same ai component in our rengine fork it should have
> same metrics and say the right price use same ai token is using and
> use atomic local ai model."

**Interpretation + plan:**

1. **One `AiConnection` powers every AI provider in the fork.** Strix
   already does this via `shared/services/strix/config.py`. Vulnhuntr
   already does this via `vulnhuntr_runner.py` (env var mapping from
   `AiConnection.provider`). Fabric already does this. Every new
   provider MUST route through `AiConnection`; no parallel env.
2. **One cost ledger across providers.** New table or JSONB column
   `ai_usage_ledger` keyed by `(ai_connection_id, run_id, provider)`
   storing `tokens_in / tokens_out / cost_usd / priced_at`.
   Vulnhuntr finishes a scan → writes one row. Strix finishes → writes
   one row (`spent_usd` already landed on `StrixRun`).
   Correlation view + cost dashboard read from this ledger, not
   provider-specific columns.
3. **One price source.** The price per model lives on `AiConnection`
   (new nullable `input_cost_per_mtok` + `output_cost_per_mtok`
   columns). For Strix runs these are passed through as
   `STRIX_LLM_INPUT_COST_PER_MTOK` / `STRIX_LLM_OUTPUT_COST_PER_MTOK`.
   For Vulnhuntr runs they're used to post-compute cost from Vulnhuntr's
   reported usage. The LLM provider's reported price is the fallback
   when the AiConnection doesn't override.
4. **Default to a local atomic model.** The seeded `AiConnection` the
   fork ships with points at a local Ollama install
   (`http://localhost:11434`) with a small code-capable model
   (`qwen2.5-coder:7b` or similar — pick in Phase 1 after checking
   which model the operator has pulled locally). Zero per-run cost by
   default; the operator opts in to Anthropic/OpenAI explicitly.

**Phase 1 adds** the ledger table + price columns. Phase 4's cost
dashboard reads the ledger. Phase 5-04's provider comparison uses the
ledger for "same model, both providers" fairness.

---

## 10. Phase 0.5 — Strix-fork PR list

Three PRs needed against `kdairatchi/strix` before certain rengine
phases can be called "done":

| PR | Flag | Blocks | Fallback |
|---|---|---|---|
| #1 | `--scope-allowlist host[,host...]` enforced in tool dispatcher | Phase 6 "runtime layer scope guard" | Container-network firewall (ships in Phase 6) |
| #2 | `--read-only` or `--no-exploit-poc` strips exploit tools | Phase 6 "exploit opt-in enforcement" | Instruction-level clause + network isolation (ships in Phase 6, weak) |
| #3 | `--tracer-sink stdout-jsonl` mirrors Convex events locally | Phase 3 "progress streaming" and Phase 4 "live run view" quality | Poll `strix_runs/<name>/run.json` + tail stderr (ships in Phase 3) |

PR #1 is critical. PRs #2 + #3 are important but have viable
fallbacks. All three live in `kdairatchi/strix`, not in this fork.

---

## 11. Benchmark target (Phase 7)

Operator asked: pick a VDP or BBP target under
`~/claude-bug-bounty/targets/` (or Juice Shop). Scope policy must be
READ before a benchmark runs.

**Candidates (all have a `SCOPE.md` next to them):**

- `targets/23andme_bbp/` — H1 BBP
- `targets/8x8-bounty/` — Bugcrowd
- `targets/_sandbox-windows/` — self-owned sandbox (safe)

Alternative: OWASP Juice Shop in docker-compose — self-owned,
no scope policy needed, standard benchmark.

**Decision deferred to Phase 7.** The operator noted "clean up all
docker on host before" — host currently runs 10+ containers (DVWA
labs, projectdiscovery sandbox tools, bench DBs). That cleanup is
operator-driven (destructive). Phase 7 will prompt before running
anything heavy.

---

## 12. Open questions for operator

1. Confirm the three Strix-fork PRs (#1 critical, #2/#3 important) are
   in scope for this agency, or do they belong to a separate workstream
   in `kdairatchi/strix`?
2. For Decision D's "atomic local model" default — which Ollama model
   is already pulled locally? That becomes the seeded default.
3. Container-network firewall for the Strix sandbox (Phase 6
   fallback): is nftables/iptables acceptable, or should it use a
   Docker user-defined network with egress rules only?
