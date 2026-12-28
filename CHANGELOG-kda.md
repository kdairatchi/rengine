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

## Deferred (known gaps, see `docs/kda-fork-survey.md`)

- `MobSF` runtime slot referenced in the enum but not implemented.
- Jira issue-tracker adapter has two `NotImplementedError` entry
  points.
- The Ask subsystem (`AskSubject.ASSET | ESTATE`) does not yet have
  Binary, AndroidRun or EvidenceBundle as subjects — AI cannot
  answer questions scoped to those tables.
- No frontend page consumes the Android run routes or the evidence
  ingest route yet. Backend wires, UI doesn't.
- No CLI `rengine android follow <run_id>` subscriber on top of
  `mode.live`; the plumbing is in place, the HTTP wire (SSE route)
  is deferred.
