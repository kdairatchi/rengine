"""Local exploit-db PoC lookup via searchsploit, appended to CveIntel.

[sidecar-ok: offline PoC source distinct from vulnx remote CVE API.
Extends the stock CveIntel model's `pocs` list rather than adding a
parallel table — see shared/services/vulnx.py for the shape.]

searchsploit maintains the local exploit-db clone and has a JSON mode
keyed by CVE: `searchsploit --cve CVE-2024-6387 -j`. This service runs
that lookup for each CVE in a scan, de-dupes against the PoC URLs vulnx
already fetched, and appends the new PoCs (source=exploit-db, with the
local file path) to CveIntel.pocs.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import TYPE_CHECKING

from shared.logging import get_logger

if TYPE_CHECKING:
    from sqlalchemy.orm import Session

# inline because shared.utils.text pulls sqlalchemy at module load; the
# regex matches shared.utils.text.strip_control's pattern verbatim —
# strips all C0 control bytes except TAB (0x09), LF (0x0a) and CR (0x0d)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _strip_control(value: str) -> str:
    return _CTRL_RE.sub("", value)

logger = get_logger(__name__)

BINARY = "searchsploit"
SOURCE_TAG = "exploit-db"
TIMEOUT_SECONDS = 15
MAX_POCS_PER_CVE = 25
MAX_PATH_LEN = 500


class SearchsploitError(RuntimeError):
    pass


@dataclass
class LookupResult:
    cves_queried: int = 0
    pocs_added: int = 0
    failed: int = 0


def available() -> bool:
    return shutil.which(BINARY) is not None


def _lookup(cve: str) -> list[dict]:
    """Return raw exploit rows for one CVE. Empty list if searchsploit
    returned nothing or the binary is missing."""
    if not available():
        return []
    try:
        proc = subprocess.run(
            [BINARY, "--cve", cve, "-j"],
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise SearchsploitError(str(exc)) from exc
    if proc.returncode not in (0, 1):
        raise SearchsploitError(
            f"searchsploit exited {proc.returncode}: {proc.stderr[:200]!r}"
        )
    try:
        payload = json.loads(proc.stdout.decode("utf-8", errors="replace") or "{}")
    except ValueError as exc:
        raise SearchsploitError(f"searchsploit JSON parse: {exc}") from exc
    rows = payload.get("RESULTS_EXPLOIT") or []
    return [r for r in rows if isinstance(r, dict) and r.get("EDB-ID")]


def _to_poc(row: dict) -> dict | None:
    edb_id = str(row.get("EDB-ID") or "").strip()
    if not edb_id or not edb_id.isdigit():
        return None
    local_path = str(row.get("Path") or "")[:MAX_PATH_LEN] or None
    title = _strip_control(str(row.get("Title") or ""))[:200] or None
    added = row.get("Date_Added") or row.get("Date_Published")
    return {
        "url": f"https://www.exploit-db.com/exploits/{edb_id}",
        "source": SOURCE_TAG,
        "added_at": added,
        "local_path": local_path,
        "title": title,
    }


def _append_unique(existing: list[dict], new: list[dict]) -> tuple[list[dict], int]:
    """Union existing PoCs with new ones, de-duped by URL. Returns the
    merged list (capped at MAX_POCS_PER_CVE) plus the net-added count."""
    seen = {str(p.get("url") or "") for p in existing if isinstance(p, dict)}
    added = 0
    out = list(existing)
    for poc in new:
        url = poc.get("url")
        if not url or url in seen:
            continue
        if len(out) >= MAX_POCS_PER_CVE:
            break
        out.append(poc)
        seen.add(url)
        added += 1
    return out, added


def enrich(session: "Session", cves: list[str]) -> LookupResult:
    """Look up each CVE and append new exploit-db PoCs to its CveIntel row.

    Skips CVEs that have no CveIntel row yet — searchsploit layers on
    top of vulnx; a row with no vulnx base is a sign vulnx hasn't run or
    the key isn't configured. In that case the caller should run vulnx
    first.
    """
    from sqlalchemy import select  # noqa: PLC0415

    from shared.models.threat_intel import CveIntel  # noqa: PLC0415

    result = LookupResult()
    if not available():
        logger.info("searchsploit binary missing, skipping")
        return result

    keys = sorted({c.strip().upper() for c in cves if c and c.strip()})
    if not keys:
        return result

    rows = session.execute(
        select(CveIntel).where(CveIntel.cve.in_(keys))
    ).scalars().all()
    by_cve = {row.cve: row for row in rows}

    from shared.utils.datetime import utc_now  # noqa: PLC0415

    for cve in keys:
        row = by_cve.get(cve)
        if row is None:
            continue
        try:
            raw = _lookup(cve)
        except SearchsploitError:
            result.failed += 1
            logger.debug("searchsploit lookup failed", cve=cve, exc_info=True)
            continue
        result.cves_queried += 1
        if not raw:
            continue
        candidates = [p for p in (_to_poc(r) for r in raw) if p is not None]
        if not candidates:
            continue
        merged, added = _append_unique(list(row.pocs or []), candidates)
        if added == 0:
            continue
        row.pocs = merged
        row.poc_count = len(merged)
        row.fetched_at = utc_now()
        session.add(row)
        result.pocs_added += added

    session.commit()
    return result


def enrich_scan(session: "Session", scan_id) -> LookupResult:
    """Look up every CVE a scan touched. Mirrors vulnx.enrich_scan."""
    from sqlalchemy import text  # noqa: PLC0415

    cves = (
        session.execute(
            text(
                """
                SELECT DISTINCT upper(btrim(c.cve)) AS cve
                FROM vulnerabilities v
                CROSS JOIN LATERAL jsonb_array_elements_text(v.cve_ids::jsonb) AS c(cve)
                WHERE v.scan_id = :scan_id
                """
            ),
            {"scan_id": str(scan_id)},
        )
        .scalars()
        .all()
    )
    return enrich(session, list(cves))
