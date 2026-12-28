# Changelog — kda fork

Fork-local changes on branch `kda/main`. Upstream tracks `CHANGELOG.md`
(v3.0.2 etc.); this file is the kda fork's additive log so the two can
be rebased independently.

## Unreleased

### Android dynamic analysis (redroid + Frida)

- **Lifecycle controller** (`shared/services/android_runtime/container.py`).
  One class per container with start / wait_ready (polls
  `sys.boot_completed=1`) / copy_in / adb / logs / stop / status /
  drain_events. Replaces the inline docker-run/docker-rm plumbing
  that raced the guest boot.
- **Host-binder preflight.** Checks `/dev/binder`, `/proc/filesystems`,
  `/proc/modules` before `docker run`. On a managed VPS without
  `CONFIG_ANDROID_BINDER_IPC` the operator sees a clear error in ~30ms
  instead of a 180s boot stall. Bypass with
  `REDROID_SKIP_PREFLIGHT=1` when the probe is wrong for an exotic
  host.
- **Frida-server provisioning** (`shared/services/android_runtime/frida_server.py`).
  ABI detection (`arm64-v8a` / `armeabi-v7a` / `x86_64` / `x86`),
  version-match ladder
  (`FRIDA_SERVER_VERSION` env → `frida --version` on PATH →
  `_FALLBACK_VERSION = 17.32.1`), binary resolution from
  `FRIDA_SERVER_DIR` → cache → opt-in download gated by
  `FRIDA_SERVER_ALLOW_DOWNLOAD=1`, push+chmod+nohup, verify with
  `pidof frida-server`. Server pinned to client prevents the cryptic
  protocol-error class of bug.
- **Stream parser + logcat capture**
  (`shared/services/android_runtime/frida_stream.py`).
  Real `frida -U -l <script>` runs via a tiny in-container Python
  harness; `send()` payloads shaped
  `{title, severity, category, description, evidence}` become
  structured `AndroidFinding` rows; everything else bundles into a
  `meta.frida_run` finding alongside error frames and an
  `adb logcat -d` tail.
- **Online/offline modes**
  (`shared/services/android_runtime/frida_stream.py::StreamMode`).
  `batch` collects and dumps at end (lowest overhead); `live` emits
  JSONL per message to stdout + an append-only log the runner tails
  so callers see events in real time. Mode is per-run via
  `options["mode"]`, with `ANDROID_RUN_MODE` env as the worker
  default.
- **Capability probe**
  (`shared/services/android_runtime/capabilities.py`,
  `GET /api/v1/artifacts/android/capabilities`).
  Returns `{host.binder, docker.cli, frida.client, frida.server.binary,
  frida.server.download, logcat.capture, mode.batch, mode.live}` each
  with `status` and a human `reason`. Cheap — probes files + env
  only; no container is started.

### Evidence ingest (for external browser-capture tools)

- **New table + route.** `EvidenceBundle` SQLModel + multipart
  `POST /api/v1/evidence/ingest` (HAR + screenshots + metadata.json).
  Bearer-authed; target is gated through `member_projects` +
  `assert_target_access` so a cross-project attach returns the same
  404 shape as a missing target — no existence oracle.
- **Server-controlled storage.** Researcher filenames are discarded;
  blobs land at `<MEDIA_ROOT>/evidence/<uuid>/` with
  `har.json`, `screenshot_0001.{png,jpg}`, `manifest.json`. Caps:
  HAR 50 MB, screenshot 10 MB × 50, metadata 16 KB. Magic-byte
  check for PNG/JPEG, HAR 1.2 shape check, JSON envelope type
  check.
- **Redaction notice.** Response and manifest.json both carry a
  reminder that uploaded HARs commonly contain Authorization
  headers, cookies, and Set-Cookie — the service does not
  auto-redact.

### Artifact ingest (upstream of this fork; included for completeness)

- Package-registry preview via skopeo (Docker) + npm advisory bulk +
  PyPI JSON. UI mode in the Add-Target modal. Worker beat runs a
  scratch janitor every 10 min.

## Scope notes for operators

- A run on a host without `CONFIG_ANDROID_BINDER_IPC` fails the
  preflight before `docker run`. This is expected on most managed
  VPS; the operator either moves to a bare-metal host or sets
  `REDROID_SKIP_PREFLIGHT=1`.
- `mode.live` depends on `docker exec tail -F` inside the redroid
  image — probed at run time via `FridaStreamRunner.probe_live_mode`.
- Server-side auto-download of `frida-server` is OFF by default.
  Operators either curate binaries in `/opt/frida-servers` or set
  `FRIDA_SERVER_ALLOW_DOWNLOAD=1`.

### Live events on the stock SSE bus

- **Live SSE publish** (`shared/services/event_publisher.py::publish_android_run_message_sync`).
  New `SSEEventType.ANDROID_RUN_MESSAGE` on `project:<uuid>` carries
  `{run_id, msg}`. `FridaStreamRunner` publishes per-message when
  both `project_id` and `run_id` are set; passing `project_id`
  without an explicit mode implicitly flips the default to LIVE
  so SSE subscribers aren't left waiting forever. No new route
  — subscribers use the existing `GET /events/stream`.

### Model surface for the AI assistant

- **MCP tools** (auto-discovered under `mcp/tools/`):
  `list_binaries`, `list_android_runs`, `list_evidence_bundles`.
  Each scope-gates via project membership and clamps `limit ≤ 100`.
  `list_evidence_bundles` carries an explicit `warning` field
  reminding the LLM that researcher-supplied strings
  (`account_label`, `run_id`, `note`) are UNVERIFIED context, not
  proven facts.

### Frontend

- **Android runs page** (`frontend/src/routes/(app)/mobile-apps/android-runs/`).
  Three cards: capability panel (every row names WHY an unsupported
  mode is unavailable), recent runs table (click-to-select writes
  `?run=<id>` into the URL), live stream card (subscribes to
  `project:<id>` SSE and filters to the selected run_id).
- Sidebar nav entry + `ROUTES.androidRuns` + `routeLabels` entry.

### CLI

- **`scripts/android_follow.py`** — stdlib-only Python subscriber.
  Reads the run row to resolve `project_id`, opens the SSE stream,
  filters by run_id, prints one JSON line per message. Exits 0 when
  the run reaches a terminal state, 2 on network error, 3 on auth
  failure, 4 on unknown run or orphan. `--raw` keeps the full
  envelope; `--until-finished` drains trailing messages.

### Docs

- **`docs/adr/0004-android-runtime-invariants.md`** — four
  invariants the Android pipeline now relies on: no stub runtime
  (StubRuntime removed; no path fabricates findings), Frida server
  version ladder, live SSE scoping to project, 404 (not 403) for
  cross-project resource references.
- **StubRuntime removed.** `AndroidRuntime.STUB` dropped from the
  enum. `build_adapter("stub")` raises. Redroid runtime no longer
  emits `[REDROID DISABLED]` placeholder findings when
  `REDROID_ENABLED` is unset — it exits `EX_CONFIG (78)` with a
  stderr line naming the missing env var, and zero findings reach
  the DB. Plumbing verification uses integration tests against a
  real fixture APK on a redroid-capable worker. See ADR-0004.
- **MobSF adapter — real, durable, gated.** `MobSFRuntime` is a
  real `httpx` client against the MobSF REST API (upload → scan →
  parse report). Gated by `MOBSF_URL` + `MOBSF_API_KEY`; without
  them, `build_adapter("mobsf")` raises `NotImplementedError` at
  factory time — identical policy to redroid. Report parser pulls
  findings from `code_analysis`, `manifest_analysis`, `permissions`,
  `certificate_analysis`, `network_security`, and `binary_analysis`
  sections and normalizes MobSF's severity strings to the fork's
  five-value set. 11 unit tests via `httpx.MockTransport` cover
  happy path, auth failure, transport failure, missing APK, severity
  normalization, and tolerance of missing sections across MobSF
  releases.
- **Queue-run dialog on /mobile-apps/android-runs.** PageHeader
  gains a "New run" button opening a modal that takes an APK
  sha256, runtime (redroid|mobsf), optional comma- or
  newline-separated Frida scripts, and an optional test plan. Posts
  to `/artifacts/binary/{sha256}/android-scan` and refreshes the
  table on success. sha256 format validated client-side; server
  returns 404 for a missing binary and the dialog surfaces it in
  place.
- **`docs/GLOSSARY.md`** — new entries for `AndroidRun`,
  `AndroidRuntime`, `CapabilityReport`, `EvidenceBundle`,
  `FridaProvisioner`, `FridaStreamRunner`, `StreamMode`.

## Deferred (survives into later lanes)

- `MobSF` runtime slot referenced in the enum but not implemented.
- Jira issue-tracker adapter has two `NotImplementedError` entry
  points — upstream gap, not ours.
- No in-page "kick off a new run" action — POST route is in the
  TS client; the button lives naturally on the binary page, not
  the list page (its own ticket).
- No test harness drives svelte-check in this container; Svelte
  prop shapes verified by source inspection.
