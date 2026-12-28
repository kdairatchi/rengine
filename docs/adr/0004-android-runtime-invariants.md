# ADR-0004: Android runtime invariants

## Status

Accepted — 2026-12-28

## Context

Tickets 42a→42c add Android dynamic analysis to the fork: a redroid
container runs an APK, Frida scripts attach, messages come back as
findings. Lanes 5a→13 in this session shipped the lifecycle
controller, frida-server provisioning, stream parser, online/offline
modes, capability surface, live SSE broadcast, UI page, and CLI
follower.

Four decisions came up repeatedly in that work and deserve a durable
record so a future change doesn't walk them back:

1. **Does a stub runtime exist?** Any runtime that emits findings
   from a canned template, not from the real device, is a trap: the
   dashboard shows rows, operators triage them, and nothing was
   actually tested.
2. **How is the Frida server version picked?** A mismatch between
   client and server surfaces as cryptic protocol errors, not a
   clear failure mode.
3. **Who sees live events on the bus?** Any project member, no
   project member, or just the run's owner?
4. **What does a cross-project resource reference return?** 403, 404
   with detail, or 404 with the same shape as a missing resource?

## Decision

### 1. No stub runtime. No fabricated findings. Ever.

`StubRuntime` is removed. `AndroidRuntime.STUB` is removed from the
enum. `build_adapter("stub")` raises `NotImplementedError`. The
redroid runtime no longer returns a `[REDROID DISABLED]` placeholder
when `REDROID_ENABLED` is unset — it exits with `EX_CONFIG` (78),
empty findings, and a stderr line that names the missing env var.

The only acceptable output of a runtime is observations from the
real device. A worker whose runtime is unavailable raises at
build time so a half-built environment cannot pretend to scan.

Rationale: a labeled placeholder finding looks fine in the DB and
in the UI. Every downstream consumer — triage queue, dashboard
window counts, AI assistant, CLI subscribers — trusts the row.
Operators trained on seeing `[STUB]` findings learn to tune out
every low-severity row. When a real `meta.*` finding later shows
up, it gets ignored too. The fix is not a better label; the fix
is to never emit the row in the first place.

For plumbing verification without redroid: run the fork's
integration tests against a real fixture APK (`tests/fixtures/`)
on a worker that has redroid available. If no such worker is
available, the test is BLOCKED, not stubbed around.

### 2. Frida server version ladder: env > client > fallback

`FridaProvisioner` picks the version through a fixed, deterministic
ladder:

1. `FRIDA_SERVER_VERSION` env var (operator override, highest
   priority — covers pinned deployments)
2. `frida --version` on PATH, when the client is installed on the
   worker (what the connecting client will speak)
3. `_FALLBACK_VERSION` constant in the code (`17.32.1` at this
   writing — the newest stable that matched our first production
   deployment)

Downloading from the Frida GitHub Releases is OFF by default and
only consulted when `FRIDA_SERVER_ALLOW_DOWNLOAD=1` is set. Even
then it never upgrades an operator's pinned version — the download
is purely to materialise the version the ladder already decided
on.

Rationale: Frida's wire protocol changes between major versions
and sometimes between minors. A mismatch produces errors like
"module-cannot-be-found" or truncated messages that look like
container problems, not version problems. Pinning explicitly from
one source of truth per worker is cheaper than debugging those
later.

### 3. Live SSE scoped to `project:<project_id>`, not per-run

Live Android events publish to the stock `project:<project_id>`
channel with event type `android_run_message`. The payload carries
the `run_id` as a field so a subscriber can filter client-side; the
server does NOT demultiplex per-run.

Alternatives considered:
- A per-run channel (`android_run:<id>`): would require the user
  to know the run_id before subscribing and would break the stock
  `project:<uuid>` validator pattern. Routing changes would be
  needed for every project-level viewer to also see android events.
- A broadcast channel: leaks another project's runs.

Project-level scoping piggybacks on the existing
`may_open(access, project_id)` gate, matches every other
project-scoped SSE event, and lets the browser filter cheaply.

A run without a `project_id` (orphan) still executes, but the
worker stays silent on the bus. The CLI `android_follow.py` script
and the UI page both detect this and tell the operator so they
aren't left wondering why nothing arrives.

### 4. Cross-project reference returns `404 target not found`

An authenticated user who references a resource in a project they
cannot access (a target, a binary, an evidence bundle) gets the
same 404 response as a user who references a resource that doesn't
exist. Not a 403.

Rationale: a 403 is an existence oracle. An attacker who can
enumerate target UUIDs could learn which UUIDs are in use by
observing 403 vs 404. A 404 that says "target not found" regardless
of whether it exists in another project closes the oracle.

This is implemented in `assert_target_access` in
`shared/services/evidence_bundle/service.py` and should be
preserved in any new write route that takes a target_id, binary_id,
or project_id from the client.

## Consequences

**Positive**
- No fabricated findings can reach the triage queue, the dashboard
  window counts, the AI assistant, or a CLI subscriber. The pipeline
  only speaks what the device observed.
- One source of truth for Frida version on each worker.
- Live SSE reuses the entire stock `project:<uuid>` gate — no new
  route, no new validator.
- No existence oracle on cross-project references.

**Negative**
- A worker without redroid cannot produce any Android run output,
  not even a sanity check. Integration tests against a fixture APK
  are the path for plumbing verification; there is no shortcut.
- The Frida fallback version ages. Bumping it requires an operator
  check that nothing in production runs an older Frida client.
- Every project member sees every live Android run in their
  project — within-project confidentiality is not modeled. If
  per-run ACLs become necessary (multi-tenant inside one project),
  this ADR must be revisited.
- 404-on-forbidden means operators cannot distinguish "wrong
  project" from "wrong UUID" in logs. The server logs the real
  reason; the client sees one shape.

## Status of related work

- Stub removal: `shared/services/android_runtime/adapter.py`,
  `shared/models/android_run.py`, `api/app/api/v1/artifacts.py`,
  `shared/services/playbook/steps.py`. No path remains that emits
  a canned finding.
- MobSF adapter: `shared/services/android_runtime/mobsf.py`. Real
  HTTP client against the MobSF REST API, gated by `MOBSF_URL` +
  `MOBSF_API_KEY`. Without them, `build_adapter("mobsf")` raises
  at factory time — identical policy to redroid.
- Lane 5a (lifecycle): `RedroidContainer` + `HostCheck` + preflight.
- Lane 5b (provisioning): `FridaProvisioner` implements the ladder.
- Lane 5c (stream): `FridaStreamRunner` default is BATCH.
- Lane 9 (modes + capabilities): `StreamMode` + `CapabilityReport`
  + `GET /artifacts/android/capabilities`.
- Lane 10 (SSE): `publish_android_run_message_sync` +
  `SSEEventType.ANDROID_RUN_MESSAGE` on the project channel.
- Lane 11 (MCP tools): `list_binaries`, `list_android_runs`,
  `list_evidence_bundles` auto-discovered under `mcp/tools/`.
- Lane 12 (UI): `/mobile-apps/android-runs` page.
- Lane 13 (CLI): `scripts/android_follow.py`.
