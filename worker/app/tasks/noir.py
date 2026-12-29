"""T-100 — Celery task: execute a queued noir source-audit run.

Wired from the API endpoint:

    run, resolved = await NoirSourceService(s).queue_scan(binary.id, ...)
    from shared.services.celery_dispatch import dispatch_noir_run
    dispatch_noir_run(run.id)

The run row is a StrixRun with provider="noir" — the model is shared
across source-audit backends (see shared/models/strix_run.py:71 note
that the provider column exists for exactly this reason).
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import uuid
from pathlib import Path

from celery import shared_task
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.database import get_sync_session
from shared.logging import get_logger
from shared.models.binary_finding import BinaryFinding
from shared.models.strix_run import StrixRun, StrixRunState
from shared.services.noir.bridge import noir_findings_to_binary_rows
from shared.utils.datetime import utc_now

logger = get_logger(__name__)

_NOIR_BINARY = os.environ.get("NOIR_BINARY", "noir")
_NOIR_TIMEOUT_SEC = int(os.environ.get("NOIR_TIMEOUT_SEC", "900"))


@shared_task(name="app.tasks.noir.run", bind=True, max_retries=1)
def run(self, run_id: str) -> dict:
    """Pick up one queued noir run → invoke noir → write result."""
    with get_sync_session() as session:
        return _execute(session, uuid.UUID(run_id))


def _execute(session, run_id: uuid.UUID) -> dict:
    row = session.get(StrixRun, run_id)
    if row is None:
        return {"skipped": "run not found", "run_id": str(run_id)}
    if row.state != StrixRunState.QUEUED.value:
        return {"skipped": f"not queued: {row.state}", "run_id": str(run_id)}
    if row.provider != "noir":
        return {"skipped": f"not a noir run: provider={row.provider}"}

    target = row.target
    if not target or not Path(target).exists():
        row.state = StrixRunState.FAILED.value
        row.finished_at = utc_now()
        row.stderr_tail = f"target path missing: {target}"
        session.add(row)
        session.commit()
        return {"failed": "missing_target", "run_id": str(run_id)}

    row.state = StrixRunState.RUNNING.value
    row.started_at = utc_now()
    session.add(row)
    session.commit()

    # Base argv — passive-scan is on by default so operator gets real
    # alerts in addition to the endpoint inventory.
    # Flags verified against `noir scan --help` (v1.5.0):
    #   -b PATH    base path (repeatable; positional also works)
    #   -f json    output format
    #   --no-color --no-spinner --no-log  stdout is pure JSON (no log lines)
    #   -P         --passive-scan (adds passive_results[] to the output)
    argv = [
        _NOIR_BINARY,
        "scan",
        "-b",
        str(target),
        "-f",
        "json",
        "--no-color",
        "--no-spinner",
        "--no-log",
    ]
    if "passive-scan=on" in (row.instruction or ""):
        argv.append("-P")

    logger.info("noir.run: launching", argv=shlex.join(argv), run_id=str(run_id))
    try:
        proc = subprocess.run(  # noqa: S603 — argv list, no shell
            argv,
            capture_output=True,
            text=True,
            timeout=_NOIR_TIMEOUT_SEC,
            check=False,
        )
    except FileNotFoundError:
        row.state = StrixRunState.FAILED.value
        row.stderr_tail = f"noir binary not found at {_NOIR_BINARY}"
        row.finished_at = utc_now()
        session.add(row)
        session.commit()
        return {"failed": "noir_missing", "run_id": str(run_id)}
    except subprocess.TimeoutExpired:
        row.state = StrixRunState.FAILED.value
        row.stderr_tail = f"noir scan timed out after {_NOIR_TIMEOUT_SEC}s"
        row.finished_at = utc_now()
        session.add(row)
        session.commit()
        return {"failed": "timeout", "run_id": str(run_id)}

    row.exit_code = proc.returncode
    row.stderr_tail = (proc.stderr or "")[-2000:]

    parsed = _parse_noir_json(proc.stdout or "")
    row.result_json = parsed

    if proc.returncode == 0:
        row.state = StrixRunState.SUCCEEDED.value
    else:
        row.state = StrixRunState.FAILED.value
    row.finished_at = utc_now()
    session.add(row)
    session.commit()

    bridged = 0
    if (
        row.state == StrixRunState.SUCCEEDED.value
        and row.binary_id is not None
        and row.result_json
    ):
        try:
            bridged = _bridge(session, row)
            row.findings_count = bridged
            session.add(row)
            session.commit()
        except Exception as exc:  # noqa: BLE001
            logger.warning("noir: bridge to BinaryFinding failed: %s", exc)

    return {
        "run_id": str(run_id),
        "state": row.state,
        "findings": bridged,
    }


def _parse_noir_json(stdout: str) -> dict:
    """Parse noir v1.5.0 `-f json` stdout.

    Verified shape (from `noir scan ... -f json --no-log`):
        {
          "endpoints": [{method, url, protocol, kind, tags, params,
                         callees, internal, details: {code_paths: [{path, line}],
                         technology}}],
          "passive_results": [...],
          "errors": [...]
        }

    We normalize `passive_results` → our internal `alerts` key so the
    bridge (shared/services/noir/bridge.py) keeps a single schema.
    """
    stdout = (stdout or "").strip()
    if not stdout:
        return {"endpoints": [], "alerts": [], "errors": []}
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError:
        return {
            "endpoints": [],
            "alerts": [],
            "errors": [],
            "raw_stdout": stdout[:4000],
        }

    # Older noir variants emitted a bare array of endpoints.
    if isinstance(payload, list):
        return {"endpoints": payload, "alerts": [], "errors": []}

    if isinstance(payload, dict):
        endpoints = payload.get("endpoints") or payload.get("entries") or []
        # v1.5.0 key is `passive_results`; keep legacy keys as fallback.
        alerts = (
            payload.get("passive_results")
            or payload.get("alerts")
            or payload.get("rules")
            or payload.get("passive_scan")
            or []
        )
        errors = payload.get("errors") or []
        return {
            "endpoints": endpoints if isinstance(endpoints, list) else [],
            "alerts": alerts if isinstance(alerts, list) else [],
            "errors": errors if isinstance(errors, list) else [],
        }
    return {"endpoints": [], "alerts": [], "errors": []}


def _bridge(session, row: StrixRun) -> int:
    rows = noir_findings_to_binary_rows(
        row.result_json,
        binary_id=row.binary_id,
        project_id=row.project_id,
    )
    if not rows:
        return 0
    stmt = pg_insert(BinaryFinding.__table__).values(rows)
    stmt = stmt.on_conflict_do_update(
        constraint="uq_binfind_binary_fp",
        set_={
            "severity": stmt.excluded.severity,
            "template_id": stmt.excluded.template_id,
            "matched_at": stmt.excluded.matched_at,
            "cwe_ids": stmt.excluded.cwe_ids,
            "cve_ids": stmt.excluded.cve_ids,
            "description": stmt.excluded.description,
            "evidence": stmt.excluded.evidence,
            "last_seen": stmt.excluded.last_seen,
        },
    )
    session.execute(stmt)
    session.commit()
    return len(rows)
