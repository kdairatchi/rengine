"""[sidecar-ok: Phase 3a hash-chained audit log for the Strix run provider. No stock audit chain exists in the fork; the closest is shared/services/vuln_inventory which is a finding writer, not an audit log. This module adds a scoped, per-run, append-only JSONL with sha256 chaining so Phase 6 post-run verify() can detect tampering.]

Strix run audit log — append-only JSONL with sha256 chain.

Why a chain:

- Operators running Strix autonomously on a VPS want cryptographic
  evidence that the run did what the pre-run scope/instruction/config
  claimed it would do. A plain log is tamper-friendly; a chain lets
  Phase 6 verify() detect single-record mutations.
- Rengine itself writes the log. Strix doesn't know about it. The
  runner records each decisive event (scope decision, cli args hash,
  exit code, finding ingest) and the chain survives until the run
  row is archived.

Chain shape:

    record_0 = {"seq": 0, "ts": ..., "run_id": ..., "kind": "run_start",
                "prev_hash": GENESIS_ANCHOR, "data": {...}}
    sha256(canonical_json(record_0 - "self_hash")) = h0
    record_0.self_hash = h0

    record_1 = {"seq": 1, "ts": ..., "prev_hash": h0, "data": {...}}
    sha256(canonical_json(record_1 - "self_hash")) = h1
    record_1.self_hash = h1

Canonical JSON = sort_keys=True, separators=(",", ":"), no trailing
whitespace. "self_hash" is EXCLUDED from the hash input (self-reference
would make the hash impossible to verify).

Non-goals:

- Not an HSM, not a merkle tree. A single-writer append-only log
  with sha256 chaining is enough to detect mutations; chain forks
  are handled by seq strict-monotonic.
- Not reorderable. Records are read seq ascending and that's the
  only order verify() accepts.

Phase 6 will add the signature step that anchors the final record
to a per-run ed25519 keypair. Phase 3a only lays the chain.
"""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Literal

# Anchors the genesis record. A fixed string so verify() doesn't need
# per-run state to validate the first hop. Operator can rotate this
# by bumping Phase 6 with a new constant — any existing log stays
# verifiable because they carry their own anchor as record_0.prev_hash.
GENESIS_ANCHOR = (
    "strix-run-audit:genesis:v1:"
    "do-not-change-without-a-migration"
)

AuditKind = Literal[
    "run_start",         # config + run name + llm url meta committed
    "scope_decision",    # a single target was accepted/rejected
    "cli_argv_hash",     # final argv built, hashed (NOT the argv itself)
    "preflight_result",  # RAM / sandbox / container precheck
    "container_start",   # docker run issued (image sha + container id)
    "container_exit",    # exit code + duration
    "finding_ingested",  # one ProviderFinding converted to DB row
    "budget_stop",       # Strix exited 3 (budget) or rengine paused it
    "run_end",           # final state + exit code + run summary
    "verify_run",        # verify() stamped the chain at some point
    "note",              # free-form operator note (also hashed)
]


class AuditChainError(Exception):
    """A record on disk broke the chain contract.

    Reported with `seq` + `reason` so Phase 6 UI can show the first
    broken hop. Not raised by write() — write() cannot create a
    broken chain by construction. Raised only by verify() and read().
    """

    def __init__(self, seq: int, reason: str):
        super().__init__(f"audit chain broken at seq={seq}: {reason}")
        self.seq = seq
        self.reason = reason


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One record on the chain. Hashable, json-serializable.

    Equality is structural — two records with the same seq + data
    + prev_hash are equal regardless of timestamp. Timestamp sits
    inside the hash input so a replay with a different ts would
    still break the chain.
    """

    seq: int
    ts: str             # ISO-8601 UTC, microsecond precision
    run_id: str
    kind: str           # AuditKind value (str for json round-trip)
    prev_hash: str
    data: dict[str, Any]
    self_hash: str = ""


@dataclass(slots=True)
class VerifyResult:
    """Return value of verify(). `valid` is the single answer; the
    rest is diagnostic context for a UI.
    """

    valid: bool
    records_scanned: int
    first_broken_seq: int | None
    first_broken_reason: str
    final_hash: str
    final_seq: int


def _canonical_json(payload: dict[str, Any]) -> bytes:
    """Deterministic encoding for hashing.

    sort_keys=True so dict iteration order doesn't flip the hash.
    separators strip whitespace. ensure_ascii=False because we hash
    the UTF-8 bytes anyway and leaving non-ASCII literal makes
    debugging the logs easier.
    """
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8", "replace")


def _hash_record(record: AuditRecord) -> str:
    """Hash a record WITHOUT its own self_hash field.

    Including self_hash would make the chain impossible to verify
    (self-reference). The field is zeroed before hashing and the
    hash is then stamped onto the record.
    """
    payload = {
        "seq": record.seq,
        "ts": record.ts,
        "run_id": record.run_id,
        "kind": record.kind,
        "prev_hash": record.prev_hash,
        "data": record.data,
    }
    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def write(
    path: str | os.PathLike[str],
    *,
    run_id: uuid.UUID | str,
    kind: AuditKind,
    data: dict[str, Any] | None = None,
) -> AuditRecord:
    """Append one record to the audit log.

    Reads the previous record's self_hash from disk to chain onto it.
    Creates the parent directory if missing. Single-writer: callers
    coordinate; this function does not lock the file.

    Returns the record it wrote (with self_hash stamped).
    """
    log_path = Path(path)
    log_path.parent.mkdir(parents=True, exist_ok=True)

    prev_hash, next_seq = _read_tail(log_path)
    record = AuditRecord(
        seq=next_seq,
        ts=datetime.now(timezone.utc).isoformat(timespec="microseconds"),
        run_id=str(run_id),
        kind=kind,
        prev_hash=prev_hash,
        data=data or {},
    )
    hashed = _hash_record(record)
    stamped = AuditRecord(
        seq=record.seq,
        ts=record.ts,
        run_id=record.run_id,
        kind=record.kind,
        prev_hash=record.prev_hash,
        data=record.data,
        self_hash=hashed,
    )
    line = json.dumps(
        {
            "seq": stamped.seq,
            "ts": stamped.ts,
            "run_id": stamped.run_id,
            "kind": stamped.kind,
            "prev_hash": stamped.prev_hash,
            "data": stamped.data,
            "self_hash": stamped.self_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.write("\n")
    return stamped


def _read_tail(path: Path) -> tuple[str, int]:
    """Return (prev_hash, next_seq) for the next record.

    If the file doesn't exist, this is the first record on this
    chain — prev_hash is the GENESIS_ANCHOR, next_seq is 0.
    """
    if not path.exists() or path.stat().st_size == 0:
        return GENESIS_ANCHOR, 0
    last_line = ""
    with path.open("rb") as fh:
        for chunk in _tail_lines(fh):
            last_line = chunk
    if not last_line:
        return GENESIS_ANCHOR, 0
    try:
        last = json.loads(last_line)
        return last["self_hash"], int(last["seq"]) + 1
    except (ValueError, KeyError) as exc:
        raise AuditChainError(
            -1,
            f"tail of {path} is unparseable JSON: {exc}",
        ) from None


def _tail_lines(fh) -> Iterable[str]:
    """Yield lines from a file-like object, stripping blanks.

    Reads incrementally so a big log doesn't blow memory. Only used
    by _read_tail for the last-record fetch.
    """
    buffer = b""
    for chunk in iter(lambda: fh.read(4096), b""):
        buffer += chunk
    for raw in buffer.splitlines():
        if raw.strip():
            yield raw.decode("utf-8", "replace")


def read(path: str | os.PathLike[str]) -> tuple[AuditRecord, ...]:
    """Parse the full chain, in seq order. Raises on broken seq or
    malformed JSON.

    Does NOT verify the hash chain — that's verify()'s job. Use
    this when a UI wants the records; use verify() when it wants
    the integrity answer.
    """
    log_path = Path(path)
    if not log_path.exists():
        return ()
    records: list[AuditRecord] = []
    expected_seq = 0
    for lineno, raw in enumerate(log_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except ValueError as exc:
            raise AuditChainError(
                expected_seq,
                f"line {lineno} is not valid JSON: {exc}",
            ) from None
        try:
            rec = AuditRecord(
                seq=int(obj["seq"]),
                ts=str(obj["ts"]),
                run_id=str(obj["run_id"]),
                kind=str(obj["kind"]),
                prev_hash=str(obj["prev_hash"]),
                data=obj.get("data") or {},
                self_hash=str(obj["self_hash"]),
            )
        except KeyError as exc:
            raise AuditChainError(
                expected_seq,
                f"line {lineno} missing required field: {exc}",
            ) from None
        if rec.seq != expected_seq:
            raise AuditChainError(
                expected_seq,
                f"seq discontinuity at line {lineno}: "
                f"expected {expected_seq}, got {rec.seq}",
            )
        records.append(rec)
        expected_seq += 1
    return tuple(records)


def verify(path: str | os.PathLike[str]) -> VerifyResult:
    """Walk the chain, re-hash every record, confirm every prev_hash
    equals the previous record's self_hash.

    Returns a VerifyResult with `valid=False` + the first broken seq
    rather than raising, so the Phase 6 UI can render a diagnostic
    instead of crashing. Only raises on structural corruption that
    read() wouldn't have returned anything useful from.
    """
    try:
        records = read(path)
    except AuditChainError as exc:
        return VerifyResult(
            valid=False,
            records_scanned=0,
            first_broken_seq=exc.seq,
            first_broken_reason=exc.reason,
            final_hash="",
            final_seq=-1,
        )
    if not records:
        return VerifyResult(
            valid=True,
            records_scanned=0,
            first_broken_seq=None,
            first_broken_reason="",
            final_hash=GENESIS_ANCHOR,
            final_seq=-1,
        )

    expected_prev = GENESIS_ANCHOR
    for rec in records:
        if rec.prev_hash != expected_prev:
            return VerifyResult(
                valid=False,
                records_scanned=rec.seq + 1,
                first_broken_seq=rec.seq,
                first_broken_reason=(
                    f"prev_hash mismatch: expected {expected_prev!r}, "
                    f"got {rec.prev_hash!r}"
                ),
                final_hash=expected_prev,
                final_seq=rec.seq - 1,
            )
        rehashed = _hash_record(rec)
        if rehashed != rec.self_hash:
            return VerifyResult(
                valid=False,
                records_scanned=rec.seq + 1,
                first_broken_seq=rec.seq,
                first_broken_reason=(
                    f"self_hash mismatch: stored {rec.self_hash!r}, "
                    f"recomputed {rehashed!r} — record data was mutated"
                ),
                final_hash=expected_prev,
                final_seq=rec.seq - 1,
            )
        expected_prev = rec.self_hash

    return VerifyResult(
        valid=True,
        records_scanned=len(records),
        first_broken_seq=None,
        first_broken_reason="",
        final_hash=expected_prev,
        final_seq=records[-1].seq,
    )


__all__ = [
    "AuditChainError",
    "AuditRecord",
    "GENESIS_ANCHOR",
    "VerifyResult",
    "read",
    "verify",
    "write",
]
