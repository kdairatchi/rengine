# Glossary

Terms used across the fork. Kept to canonical vocabulary — no synonyms, no implementation detail.

## A

- **AndroidRun** — one row per Android dynamic-analysis invocation. Lifecycle: `queued → running → succeeded | failed`. Carries binary_id, runtime slot, frida_scripts, optional project_id (required for live SSE broadcast), result_json with findings, exit_code, stderr tail, and timestamps. Rows with no project_id are orphans — they still run, but the worker stays silent on the bus. On the `succeeded` edge, findings bridge into `BinaryFinding` (capability `android.dynamic_analysis.<runtime>`) so they land on the Vulnerabilities view and dashboard the same way Strix source findings do. FAILED runs skip the bridge (ADR-0004).
- **AndroidRuntime** — the pluggable backend that executes an `AndroidRun`: `redroid | mobsf`. Both are real adapters. `redroid` runs a local container + Frida scripts, gated by `REDROID_ENABLED`. `mobsf` is an HTTP client against the MobSF REST API, gated by `MOBSF_URL` + `MOBSF_API_KEY`. A worker without either runtime configured raises `NotImplementedError` at `build_adapter` time — nothing in the pipeline fabricates findings.
- **Artifact** — a stored file that a scan analyzes end-to-end as one unit. A binary, an APK, a firmware image, an installer. Everything in `SurfaceDimension.ARTIFACTS` is an artifact. A URL fetched in passing is not an artifact.
- **ArtifactKind** — the discriminator on an `Artifact`: `ELF | PE | MACHO | MACHO_UNIVERSAL | DYLD_CACHE | APK | NPM_PACKAGE | PYPI_PACKAGE | DOCKER_IMAGE | UNKNOWN`. Later tickets add `INSTALLER`, firmware variants, and the remaining package kinds. Set by the `SubtypeDetector` on ingest; updatable on re-detect; never user-editable.
- **ArtifactProvider** — an adapter that `.supports(kind) -> bool` and `.run(blob, scan_ctx) -> Iterable[Finding]`. Keyed into ticket 11's capability catalog. Providers don't know about each other; the `artifact_analysis` stage dispatches to all providers that `.supports` the blob's kind.

## B

- **Binary** — the SQLModel row holding an artifact's metadata (kind, arch, sha256, size, has-debug-info, is-stripped, slices for universal binaries). The blob itself lives at `scan_media/binaries/<sha256>/blob` (see ADR-0003).
- **BinarySource** — a link from a `Binary` to its upstream (source repo, release download, installer, APK store, mirror, vendor site). Zero-or-more per Binary; auto-detected from strings/manifest or operator-attached. Ticket 33.
- **BinarySourceKind** — the discriminator on a `BinarySource`: `source_repo | release_binary | installer | apk_store | mirror | vendor_site`. `UI_CHIP_KINDS` lists them in display order; absent kinds render as greyed chips.
- **BinaryFinding** — an artifact-scoped finding (ticket 35) emitted by `ArtifactProvider.run` at ingest time. Keyed on `(binary_id, fingerprint)` where `fingerprint = sha256(capability_name|template_id|matched_at)[:16]`. No `scan_id` — these are "found at upload", not "found during a scan"; a later scan that hits the same binary writes its own `Vulnerability` row and the two coexist.
- **BinaryFindingTriage** — operator's decision on a `BinaryFinding` (ticket 38). Keyed on `(binary_id, fingerprint)` so the decision follows the blob, not any target link. States reuse the `VulnState` vocabulary (`open | confirmed | false_positive | accepted`). Suppressed states (`false_positive`, `accepted`) drop the finding from the dashboard window count (ticket 37) exactly the way `VulnerabilityTriage` does for scan-sourced findings.
- **First-project-wins** — the attribution rule for `BinaryFinding.project_id` (ticket 36). The column is denormalized from the binary's oldest `BinaryTargetLink` at persist time. A binary later linked to a second project does NOT update the row — findings stay scoped to the project that first saw the blob. Rationale: finding ownership is about discovery, not about every project that touched the blob.
- **BinaryTargetLink** — many-to-many edge between `Binary` and `Target`. Re-ingesting the same bytes under a new target produces one new link, no new blob.

## C

- **Capability** — one wrapped tool command, keyed in the capability catalog (ticket 11). Each of the 388 generated rea/zword MCP wrappers is one Capability. An `ArtifactProvider` registers itself by Capability name.
- **CapabilityReport** — the server's answer to `GET /artifacts/android/capabilities`. One row per probed piece of worker state (host binder device, docker CLI on PATH, frida client version, frida server binary resolvable, logcat available, modes available). Each row carries `{name, status, reason}` where `reason` is a human-readable string the UI shows next to the control. Cheap to call — file + env probes only; nothing starts redroid. See `shared/services/android_runtime/capabilities.py`.
- **CapabilityRerun** — an `InvestigationPlan` of kind `CAPABILITY_RERUN` that re-invokes a named capability wrapper against the finding's `Binary` blob (or a comparison blob). Executes through `app.tasks.capability_rerun.run_plan`. Ladder outcome (MATCHES_ORIGINAL / CONTRADICTS_ORIGINAL / INCONCLUSIVE) is written to `plan.result`. Ticket 19 + 19b.

## E

- **EvidenceBundle** — one researcher upload of browser-capture artifacts for a target: a HAR, 0..N screenshots, and a short metadata envelope. The researcher's `account_label`, `run_id`, and `note` are UNVERIFIED — the server records the uploader identity, hashes the HAR, and never trusts the strings to describe the account they claim. Server-owned storage at `<MEDIA_ROOT>/evidence/<uuid>/`; the researcher's filename is discarded. Access is gated through project membership; a cross-project attach returns the same 404 as a missing target so there is no existence oracle. See `shared/services/evidence_bundle/service.py`.

## F

- **Family** — one of the 28 top-level research categories in the fork's taxonomy (AUTH, AUTHZ, BINARY, MOBILE, CRYPTO, …). See `shared/definitions/taxonomy/families.yaml` for the canonical list. Each Family owns a set of Pillars, each Pillar owns a set of Requirements.
- **FridaProvisioner** — picks the right `frida-server` binary for a redroid container: ABI (`arm64-v8a → arm64`, etc.) + version. Version is resolved through a ladder: `FRIDA_SERVER_VERSION` env → `frida --version` on PATH → `_FALLBACK_VERSION` constant. Binary source is `FRIDA_SERVER_DIR` on disk; download is OFF by default and only consulted when `FRIDA_SERVER_ALLOW_DOWNLOAD=1` is set. Server version MUST match the client version — a mismatch surfaces as cryptic protocol errors from Frida itself. See `shared/services/android_runtime/frida_server.py`.
- **FridaStreamRunner** — runs one Frida script against the started redroid container. Carries a `StreamMode` (BATCH or LIVE) and optional `live_queue`, `project_id`, `run_id`. BATCH collects every `send()` for a budget and dumps a single JSON file at the end. LIVE appends each message to an in-container JSONL file, tails it with `docker exec tail -F`, pushes parsed events onto the queue, and optionally publishes to the stock SSE channel when both `project_id` and `run_id` are set.

## I

- **IngestedBlob** — the return of `Ingestor.ingest(source)`: `(path, sha256, origin, size, declared_hint)`. Purely transport — the real artifact-level identity is the `Binary` row that gets created from it.
- **Ingestor** — the `.ingest(source) -> IngestedBlob` protocol. Adapters: `FileUploadIngestor`, `LocalPathIngestor`, `URLIngestor`. Adapters are not swappable at runtime; one is picked by the ingest-request shape.
- **InvestigateTask** — one node in the Investigate planner's plan graph (ticket 18). A task has a role hint, a tool subset, a dep set, and a verdict slot. Workers execute one task at a time in isolated context.

## K

- **Kind** — synonym for `ArtifactKind`. Used in the UI and query language (`type:binary kind:pe`) where the narrower term reads better.

## P

- **Package Artifact** — an `Artifact` whose `ArtifactKind` is a package-manager kind (`NPM_PACKAGE | PYPI_PACKAGE | DOCKER_IMAGE`, more to come). Shares the Artifact pipeline with native binaries; the discriminator is the kind alone.
- **Package Coordinate** — a [PURL](https://github.com/package-url/purl-spec) (e.g. `pkg:npm/lodash@4.17.21`) referencing a specific version in a public registry. Resolvable to a download URL + sha256 at preview time.
- **Pillar** — a group of related Requirements inside a Family. Codes like `BINARY-A` or `AUTH-C`. 16 pillars per family. See `shared/services/taxonomy/loader.py` for the parser; `shared/definitions/taxonomy/*.yaml` for the data.

## R

- **Registry Ref** — ingest mode where an operator supplies a Package Coordinate instead of uploading a file or pasting a URL. Backend fetches from an allowlisted registry and returns a preview; no `Artifact` row is created until the operator confirms. Ticket 47-02.
- **RerunEvidenceLadder** — the classification a `CapabilityRerun` returns for its originating finding: `MATCHES_ORIGINAL` (rerun confirms the finding), `CONTRADICTS_ORIGINAL` (false-positive candidate), `INCONCLUSIVE` (markers didn't resolve). Decided from the subprocess stdout via a mutually-exclusive marker set keyed on the original finding's `template_id`. Stored on `InvestigationPlan.result`.
- **Requirement** — a single security invariant with a stable ID (e.g. `BINARY-A-07`, `MOBILE-H-03`), carrying CWE refs, MASVS refs, root-cause, failure mode, evidence mode, impact, hypothesis mappings, and capability hints. The leaf of the Family → Pillar → Requirement tree.
- **RequirementID** — the canonical string form of a Requirement: `<FAMILY>-<PILLAR_LETTER>-<NN>`. Immutable once published. Enforced by regex `^[A-Z]+-[A-Z]-\d{2}$`.
- **RootCauseHash** — a scanner-agnostic hash on `Vulnerability` that collapses "same vuln pattern, different host" into one triageable group. Inputs: `template_id` + sorted `requirement_ids` + scanner-normalised evidence slice. See ticket 20.

## S

- **StreamMode** — a per-run mode on `FridaStreamRunner`: `BATCH` (default — collect for a budget, dump at end; lowest overhead) or `LIVE` (emit JSONL per message; a parallel `tail -F` subscriber pushes parsed events on a queue, and SSE broadcasts to the project channel when project_id + run_id are set). Passing a `project_id` without an explicit mode implicitly flips the default to LIVE — otherwise an SSE audience would receive nothing. Env default: `ANDROID_RUN_MODE`.
- **SubtypeDetector** — the `.detect(blob) -> SubtypeResult(kind, arch, confidence, reasons)` protocol. Default adapter: `rea audit-release-exposure`. Fallback: `libmagic` + magic-byte table. `kind=UNKNOWN` is a valid result, not an error.
- **SurfaceDimension** — the output dimension a scan produces. Adding `ARTIFACTS` in ticket 12 so a binary-target scan has somewhere to deposit the blob + its derived evidence bundles.

## T

- **TargetType** — the kind of thing a target *is*: `DOMAIN | IP | IP_RANGE | ASN | URL | BINARY | APK`. Enum members, not strings. The first five are network-reachable; the last two are artifact-centric. See the `applies_to` note in `stages/base.py` for how stages opt in to each category.
- **TaxonomyRegistry** — the in-memory indexed view of the 28 Family YAMLs. One singleton loaded from `shared/services/taxonomy/loader.py:registry()`. Exposes lookups by Requirement ID, Family, Pillar, CWE, and MASVS ref.

## S

- **StrixConnection** — the slice of `AiConnection` fields the Strix integration reads at runtime (provider, model, api_key, base_url). Decoupled from the full row model so the mapping module (`shared/services/strix/config.py`) stays pure and testable. The rule is one-connection: whatever reNgine's AI features use, Strix uses — change the key once, Strix follows.
- **StrixService** — foundation-layer subprocess wrapper around the Strix CLI. Writes the JSON config, launches `strix -t … -n --config … --max-budget … -r <run_id>`, parses a newline-delimited findings file at `STRIX_FINDINGS_PATH`. Does not resolve scope, queue, or write to the DB — the stage layer (ticket 40b) does those.
