# ADR-0005 — Project-scoped authz helpers for artifact routes

Status: Accepted  ·  Date: 2026-12-28  ·  Supersedes: none

## Context

The artifacts router grew by lanes (ingest, source chips, findings,
triage, Strix, Android, evidence) with every new route copy-pasting
`_current_user: CurrentUser` as the only auth handle. That handle
only **authenticates** the caller; it does nothing to **authorize**
project access. The chatgpt-codex review on PR #1 flagged this on
the `by-target` routes; sibling scope on the Strix + Android +
sha256-keyed routes carried the same gap.

The evidence-ingest route (`POST /evidence/ingest`) already had the
right shape: resolve `member_projects(user)`, raise a 404 with the
same body as a missing resource, never a 403. That worked because
the rule lived in `shared.services.evidence_bundle.service.
assert_target_access` — a FastAPI-free function that could be
unit-tested on a host without sqlmodel.

We needed to extend that discipline to every artifact route with a
project-scoped read or write, while keeping the ADR-0004 rule that
**neither cross-project misses nor missing resources leak an
existence oracle**.

## Decision

Three helpers, all in `api/app/api/v1/_authz_helpers.py`
(fastapi-only, no sqlmodel), plus two route-level wrappers that
touch the DB:

| Helper                         | Where               | Returns / raises                                                     |
|--------------------------------|---------------------|----------------------------------------------------------------------|
| `run_visible_to`               | `_authz_helpers.py` | `bool` — is this project-scoped run visible to this access set       |
| `assert_project_in_scope`      | `_authz_helpers.py` | raises `HTTPException(404)` when a POST body's `project_id` fails    |
| `_require_target_in_scope`     | `artifacts.py`      | returns the `Target` or raises `HTTPException(404)` (missing OR xproject) |
| `_require_binary_in_scope`     | `artifacts.py`      | returns the `Binary` or raises `HTTPException(404)` (missing OR xproject) |

`_require_binary_in_scope` is backed by a new service method,
`ArtifactService.project_ids_for_binary(binary_id) -> frozenset`,
which joins `BinaryTargetLink → Target` and returns every distinct
non-null `project_id` the binary is linked to. A caller sees the
binary when their membership set intersects that frozenset.

### Rule table

| access set         | project_id = None run/binary | project_id = X run/binary |
|--------------------|------------------------------|---------------------------|
| None (superuser)   | visible                      | visible                   |
| {X, …}             | hidden                       | visible                   |
| {Y, …}             | hidden                       | **hidden (404)**          |
| empty set          | hidden                       | hidden                    |

An unassigned `project_id=None` is **hidden** from everyone except
superusers. This closes the backdoor where a caller could queue a
run with `project_id=None` to make it globally readable.

### 404, not 403

Cross-project misses return 404 with the same body shape as a
missing resource (`{"reason": "<kind>.not_found", "detail": …}`).
This matches ADR-0004 §4 and the existing evidence-ingest route,
and it keeps callers from using a 403 as a probe for resource
existence across projects.

## Routes wired

All in `api/app/api/v1/artifacts.py`:

Target-scoped (gate: `_require_target_in_scope`)
  - `GET  /artifacts/by-target/{target_id}`
  - `GET  /artifacts/by-target/{target_id}/findings`

Binary (sha256)-scoped (gate: `_require_binary_in_scope`)
  - `POST /artifacts/binary/{sha256}/sources`
  - `GET  /artifacts/binary/{sha256}/sources`
  - `GET  /artifacts/binary/{sha256}/findings`
  - `POST /artifacts/binary/{sha256}/findings/{fingerprint}/triage`
  - `POST /artifacts/binary/{sha256}/strix-source-scan`
  - `POST /artifacts/binary/{sha256}/android-scan`

Run-scoped (gate: `_run_visible_to` + optional
`_assert_project_in_scope` on the POST body)
  - `POST /artifacts/strix/scans`
  - `GET  /artifacts/strix/scans/{run_id}`
  - `GET  /artifacts/strix/scans`
  - `GET  /artifacts/android/scans/{run_id}`
  - `GET  /artifacts/android/scans`

## Consequences

**Positive**

- Every project-scoped artifact route now uses the same rule, the
  same shape, and the same error body. A future route picks up the
  pattern by referencing `_authz_helpers` and the two `_require_*`
  wrappers — the seam is explicit, not implicit.
- The rule is unit-testable on any host with fastapi installed, no
  sqlmodel required. `tests/services/test_strix_authz.py` and
  `tests/services/test_artifacts_authz.py` exercise every row of
  the rule table.
- No existence oracle: `{"reason": "binary.not_found"}` means the
  caller cannot distinguish "wrong project" from "wrong sha256".

**Negative**

- Legacy rows with `project_id = None` become invisible to anyone
  but a superuser. Operators who have been queueing with
  `project_id` unset need to either reclassify the rows (SQL
  update) or run as a superuser to see them. This is deliberate;
  grandfather-visible rows were the exact backdoor the ADR-0005
  rules close.
- Every `_require_binary_in_scope` call runs an additional DB
  query (`project_ids_for_binary`). The join is indexed
  (`BinaryTargetLink.binary_id`, `Target.id`) and returns at most
  a handful of rows per binary, so cost is a single roundtrip.

## Not in scope here (follow-ups)

- A handful of `_current_user: CurrentUser` routes in artifacts.py
  are **ingest-side** (`POST /artifacts/upload`, `.../local-path`,
  `.../ingest-url`) — those write new rows; project scoping for
  those belongs to the ingest payload design, not this gate.
- Non-artifact routes (`/vulnerabilities`, `/scans`, …) are out of
  scope here; they are gated by their own existing patterns.
