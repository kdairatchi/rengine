# ADR-0003: Content-addressed binary storage

## Status

Accepted — 2026-12-27

## Context

The fork is adding BINARY and APK as first-class `TargetType` members (tickets 12 + 13). A binary blob may show up under more than one target: the same vendor ships the same executable under Target-A ("example-corp") and Target-B ("example-corp-labs"), or the same APK is uploaded under two program handles pointing at the same mobile app. A target-owned storage layout (`scan_media/binaries/<target-id>/<filename>`) would:

- Double-store the same bytes under each target
- Prevent cross-target binary diffs (compare-runs would need to learn blob-vs-blob)
- Lie to the operator about "has anyone scanned this blob before" — the answer would depend on whether a specific target owns it, not on the blob itself
- Force deletion-of-target to either orphan or hard-delete blobs regardless of other targets referencing them

Content-addressed layouts (git, OCI registries, IPFS) solve this by keying storage on the bytes themselves. The cost is ref-counting instead of path-owning.

## Decision

Store binary blobs at `scan_media/binaries/<sha256[:2]>/<sha256>/blob`. The blob is immutable and read-only once written. A `Binary` SQLModel row holds the metadata (kind, arch, has-debug-info, strip status, original filename, size). A `BinaryTargetLink` row is the many-to-many edge between `Binary` and `Target`.

Re-ingesting bytes we already have = zero new blobs + exactly one new `BinaryTargetLink`. Deletion uses ref-counting: a blob is removed from disk only when its last `BinaryTargetLink` is removed.

Debug-symbol sibling files (`.pdb`, `.dSYM/`, `.debug`, `.map`) land under the same blob directory at `scan_media/binaries/<sha256>/symbols/<original-filename>`, because they are properties of the binary, not of any individual target.

## Consequences

**Positive**:
- Enables cross-target compare-runs: ticket 12d can diff two `Binary` rows directly without touching target tables.
- Answers "has anyone scanned this blob before" honestly, in O(1) by sha256.
- A binary that shows up under five targets is stored once, not five times.
- APK handling in ticket 13 reuses the same layout (APK is a zipped blob; the zip's sha256 is the content address).

**Negative**:
- Deletion is harder than `rm -rf` — we need the ref-count invariant to hold under race conditions. Mitigation: `BinaryTargetLink` deletion is the transaction boundary; blob removal happens in a background sweeper that re-checks the count.
- Ownership is a query, not a path — no filesystem browsing to see "what binaries does Target X have". Mitigation: the `BinaryTargetLink` index is cheap to query; the UI uses it.
- Operator can't drag-drop a binary into a per-target folder. Mitigation: ingest is always via the API anyway.

## Alternatives considered

1. **Target-owned storage** (`scan_media/binaries/<target-id>/<filename>`) — rejected for the reasons above.
2. **Target-owned with hardlinks to a dedup store** — the dedup store does exist (the content-addressed layout we picked); hardlinks on top are just a less honest version of `BinaryTargetLink` with filesystem-specific portability issues.
3. **Store in the DB as BLOB** — Postgres supports it but every scan writing a 500 MB column is a pathological pattern; keep files on disk, keep metadata in the DB.

## Related

- Ticket 12 — BINARY as a TargetType
- Ticket 12a — Artifact pipeline seam skeleton (lands this storage layout)
- Ticket 12b — Installer unpacking (reuses ref-count semantics for parent-child binary pairs)
- Ticket 13 — APK as a TargetType (reuses layout)
- Ticket 12d — Cross-blob binary diffs (made possible by this layout)
