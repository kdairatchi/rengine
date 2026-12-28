# kda fork — survey: stubs, gaps, and what isn't live

Honest survey of where the fork's new features (Android dynamic
analysis, evidence ingest, capability surface) are wired and where
they stop short. Companion to `CHANGELOG-kda.md`.

Dated 2026-12-28. Facts verified against the tree at commit
`799865b` (branch `kda/main`).

---

## 1. Stubs still in the code

| What | Where | Status | Why it's there |
|---|---|---|---|
| `StubRuntime` | (removed) | **Deleted** — ADR-0004 §1 | Emitted labeled fake findings so plumbing could be proven without redroid. Policy change: no path in the fork emits fabricated findings. `build_adapter("stub")` now raises `NotImplementedError`. Plumbing verification uses the integration tests against a real fixture APK on a redroid-capable worker. |
| `RedroidRuntime._disabled_result` | (removed) | **Deleted** — ADR-0004 §1 | Returned a `[REDROID DISABLED]` placeholder finding when `REDROID_ENABLED` was unset. Now the runtime exits `EX_CONFIG (78)` with empty findings and a clear stderr line — no row reaches the DB. |
| `MobSFRuntime` | `shared/services/android_runtime/mobsf.py` | **Implemented** — real HTTP client against the MobSF REST API | Gated by `MOBSF_URL` + `MOBSF_API_KEY`. Without them, `build_adapter("mobsf")` raises `NotImplementedError` at factory time. Upload + static scan + report parsing covered; dynamic analysis stays on redroid (that's redroid's whole point). 11 unit tests via `httpx.MockTransport`. |
| `_Jira._body / _search` | `shared/services/issue_trackers/jira.py:51, 54` | **Not a stub** — abstract Template-Method methods | Both are overridden in `JiraCloud` (lines 176, 191) and `JiraDataCenter` (lines 210, 227). An earlier survey flagged these as gaps; that reading was wrong. |
| `RedroidRuntime._run_scripts` WIRED placeholder | *previously* `redroid.py:196` | **Removed** — lane 5c replaced it | Was the "would have run for N seconds" fake-finding. Now runs real Frida. |

---

## 2. Does stock AI reach the new surfaces?

**No** — this is the biggest gap operator asked about.

| Surface | Reachable by Ask? | Notes |
|---|---|---|
| `Target` | yes (`AskSubject.ASSET`) | Upstream coverage. |
| `Estate` / project-wide rollups | yes (`AskSubject.ESTATE`) | Upstream coverage. |
| `Vulnerability.evidence` | yes | Upstream — stock AI reads this column. |
| `SoftwareCve.evidence` | yes | Upstream — same. |
| **`Binary`** (artifact ingest) | **no** | No ask tool queries `binaries` / `binary_target_links`. |
| **`AndroidRun`** (dynamic analysis) | **no** | No ask subject for runs, no tool to read `result_json` / findings. |
| **`EvidenceBundle`** (new this session) | **no** | New table; no ask coverage. |
| **`FindingBuilder` events from redroid** | **no** | `AndroidFinding.evidence` carries the Frida `events[]` and logcat; ask doesn't index it. |

**Why it matters:** operators can ask "which targets expose port
10250?" (works) but cannot ask "did any Android run flag cleartext
HTTP?" or "show me evidence bundles for target X with account
label 'staff'". Those queries require extending `AskSubject` and
registering ask tools against `android_runs`, `binaries`, and
`evidence_bundles`.

**Suggested ticket (Lane 11):** `feat(ask): binary/android/evidence
subjects + tools`. Scope: three new `AskSubject` values; three
asyncio ask-tools shaped like the existing `asset_context.py`; a
prompt tweak so the model knows what each subject answers. Roughly
one-ticket-sized.

---

## 3. Which pages are hooked up to the new backend?

Grep: `rg -nIE 'android-runs?|android/scans|android/capabilities|evidence/ingest|frida' frontend/src/`

| Backend surface | Frontend wired? | Notes |
|---|---|---|
| `POST /artifacts/ingest/*` (upstream + skopeo mode) | **yes** | `artifacts.ts::artifactsApi.previewRegistry/commitRegistry` + `add-target-modal.svelte` Registry tab. |
| `BinarySource` chips | **yes** | `components/scans/results/vulnerabilities/binary-source-chips.svelte`. |
| `POST /artifacts/android/scans` | **no** | Service + Celery wiring exists; no Svelte page consumes it. |
| `GET /artifacts/android/scans/{id}` | **no** | Same — API-only. |
| `GET /artifacts/android/capabilities` *(new this session)* | **no** | Just shipped; UI capability panel would be a separate ticket. |
| `POST /evidence/ingest` *(new this session)* | **no** | Operator asked to hold the UI until the contract settles. |
| Frida live mode `live_queue` | **no** | No subscriber. CLI "follow" + SSE route both deferred. |

**Suggested ticket (Lane 12):** `feat(frontend): android-runs page +
capability panel`. Scope: a route under `(app)/mobile-apps/android-runs`
that lists runs, opens a detail drawer, and shows the capability
report at the top so operators know what their worker supports
before kicking off.

---

## 4. What's "live" (streams partial progress) vs batch

| Surface | Mode | Can the UI see partial results? |
|---|---|---|
| Nuclei scan | batch | No — scan status polls, findings appear after completion. |
| Subfinder / amass | batch | No. |
| Nmap | batch | No. |
| httpx probe | batch | No. |
| Android run — **batch mode** | batch (default) | No. |
| **Android run — live mode** *(new this session)* | **live** | Yes — `live_queue` fills in real time. No HTTP wire yet, so the UI can't actually subscribe; needs Lane 10 (SSE route). |
| Package registry preview | batch | Yes-ish — the skopeo pull is synchronous but short. |
| Evidence ingest | one-shot | By design — operator uploads after capture. |

Live mode for anything other than Android (recon, scanners) would
need the same plumbing shape: a streaming harness, a `tail -F`-style
subscriber, a Redis-or-queue publish channel, an SSE route. Each is
its own ticket; none are built.

---

## 5. Documentation state

| Thing | Before this survey | After |
|---|---|---|
| Upstream `CHANGELOG.md` | v3.0.2 at top; no kda entries | Unchanged (would collide with upstream sync) |
| **`CHANGELOG-kda.md`** | Didn't exist | **New** — fork-local changelog, additive |
| **`docs/kda-fork-survey.md`** | Didn't exist | **New** — this file |
| `FORK_MAP.md` + `.fork-map.json` | Present; required by the fork-sidecar guard | Unchanged |
| `docs/adr/` | Exists; no new ADRs this session | Could use one for "why StubRuntime stays" and "Frida version-match policy". |
| `docs/GLOSSARY.md` | Present | Doesn't define `EvidenceBundle`, `FridaProvisioner`, `StreamMode`, `CapabilityReport` — one-ticket glossary pass. |

---

## 6. Next-ticket shortlist (ranked by payoff)

1. **Lane 10 — SSE route on `live_queue`.** Smallest cost, unblocks
   any real-time UI work. One route, one Redis-or-in-memory
   fan-out, one consumer in `artifacts.ts`.
2. **Lane 11 — Ask-subject coverage for Binary / AndroidRun /
   EvidenceBundle.** Operator asked. Three subjects, three tools.
3. **Lane 12 — Android-runs page + capability panel in the UI.**
   Backend is ready; the UI hasn't caught up.
4. **Lane 13 — `rengine android follow <run_id>` CLI.** Consumes
   Lane 10's SSE; lightweight.
5. **Glossary + ADR pass.** Short; writes down the invariants
   operators now rely on (fail-closed preflight, version-match
   ladder, cross-project 404).
6. **MobSF runtime.** Only if a target actually needs it; otherwise
   leave the enum value as a deliberate `NotImplementedError`.

None of these are blockers for lanes 5a→9. Everything landed to
date works end-to-end on a host with the prerequisites; the gaps
are *surface area* (UI, AI reach, SSE) rather than correctness.
