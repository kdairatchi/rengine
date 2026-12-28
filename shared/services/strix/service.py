"""Thin subprocess wrapper around the Strix CLI.

Does the minimum the stage/API layer (ticket 40b) will need:

- write the `--config` JSON to a scratch dir
- launch `strix -t <target> -n --config <file> --max-budget <$> --max-turns <N>`
- parse the findings file the run writes (newline-delimited JSON)
- return a StrixRunResult

Explicitly does NOT:

- queue the job (Celery sits above this)
- touch the DB (the service's caller writes rows)
- resolve scope (the stage calls `scope_checker` first)

Separating those keeps this unit testable with a fake binary.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from shared.services.strix.adapter import StrixFinding, StrixRunResult

logger = logging.getLogger(__name__)

_DEFAULT_MAX_BUDGET_USD = 2.0
_DEFAULT_MAX_TURNS = 50
_DEFAULT_TIMEOUT_SEC = 1800  # 30 min hard cap


@dataclass(slots=True)
class StrixInvocation:
    target: str
    config: dict
    run_id: str
    workspace_dir: Path
    max_budget_usd: float = _DEFAULT_MAX_BUDGET_USD
    max_turns: int = _DEFAULT_MAX_TURNS
    timeout_sec: int = _DEFAULT_TIMEOUT_SEC
    instruction: str | None = None


class StrixService:
    """Runs one Strix invocation and parses its output.

    `strix_binary` can be overridden for tests (fake binary that writes
    a canned findings file).
    """

    def __init__(self, strix_binary: str = "strix") -> None:
        self.strix_binary = strix_binary

    async def run(self, inv: StrixInvocation) -> StrixRunResult:
        inv.workspace_dir.mkdir(parents=True, exist_ok=True)
        config_path = inv.workspace_dir / "strix-config.json"
        config_path.write_text(json.dumps(inv.config))
        findings_path = inv.workspace_dir / "findings.jsonl"

        cmd = [
            self.strix_binary,
            "-t",
            inv.target,
            "-n",
            "--config",
            str(config_path),
            "--max-budget",
            str(inv.max_budget_usd),
            "--max-turns",
            str(inv.max_turns),
            "-r",
            inv.run_id,
        ]
        if inv.instruction:
            cmd.extend(["--instruction", inv.instruction])

        env = {
            **os.environ,
            # Point Strix at the workspace we control (confirmed by its
            # CLI help: `-r` run name goes under ~/.strix/runs/ by
            # default; we override via the env it respects).
            "STRIX_RUN_DIR": str(inv.workspace_dir),
            "STRIX_FINDINGS_PATH": str(findings_path),
        }

        logger.info("strix.run start target=%s run_id=%s", inv.target, inv.run_id)
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            cwd=str(inv.workspace_dir),
        )
        try:
            _, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=inv.timeout_sec
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            stderr = f"timed out after {inv.timeout_sec}s".encode()

        return self._parse_run(inv, findings_path, proc.returncode or 0, stderr)

    @staticmethod
    def _parse_run(
        inv: StrixInvocation,
        findings_path: Path,
        exit_code: int,
        stderr: bytes,
    ) -> StrixRunResult:
        findings: list[StrixFinding] = []
        if findings_path.exists():
            for line in findings_path.read_text().splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except json.JSONDecodeError:
                    logger.warning("strix: skip malformed line in %s", findings_path)
                    continue
                findings.append(
                    StrixFinding(
                        title=d.get("title") or d.get("name") or "",
                        severity=str(d.get("severity") or "unknown"),
                        description=d.get("description") or "",
                        url=d.get("url"),
                        cwe_ids=tuple(d.get("cwe_ids") or []),
                        cve_ids=tuple(d.get("cve_ids") or []),
                        evidence=d.get("evidence") or {},
                    )
                )
        stderr_text = stderr.decode("utf-8", errors="replace") if stderr else ""
        return StrixRunResult(
            run_id=inv.run_id,
            target=inv.target,
            findings=tuple(findings),
            exit_code=exit_code,
            stderr=stderr_text[-2000:],  # trim for storage
        )
