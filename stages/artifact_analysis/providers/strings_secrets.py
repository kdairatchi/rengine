"""Kind-agnostic strings + secrets provider.

Pulls printable ASCII runs ≥4 characters from a blob (classic `strings`
behavior), then matches each run against a small set of high-signal
secret regexes. Any hit becomes an `ArtifactFinding` routed to the
SECRETS surface dimension (per ticket 12 — hardcoded secrets go to
SECRETS, not VULNERABILITIES).
"""

from __future__ import annotations

import re
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    ArtifactProvider,
    IngestedBlob,
)

MIN_RUN = 4
MAX_READ = 50 * 1024 * 1024  # 50 MiB — hard cap to keep provider bounded


def extract_strings(data: bytes, min_run: int = MIN_RUN) -> list[str]:
    out: list[str] = []
    buf = bytearray()
    for b in data:
        if 32 <= b < 127:
            buf.append(b)
        else:
            if len(buf) >= min_run:
                out.append(buf.decode("ascii"))
            buf.clear()
    if len(buf) >= min_run:
        out.append(buf.decode("ascii"))
    return out


# (template_id, severity, cwe, description, compiled_regex)
_PATTERNS: tuple[tuple[str, str, tuple[str, ...], str, re.Pattern[str]], ...] = (
    (
        "fork.secrets.aws_access_key_id",
        "HIGH",
        ("CWE-798",),
        "Hardcoded AWS access key id in binary",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "fork.secrets.github_personal_token",
        "HIGH",
        ("CWE-798",),
        "Hardcoded GitHub personal access token",
        re.compile(r"\bghp_[A-Za-z0-9]{36}\b"),
    ),
    (
        "fork.secrets.gitlab_personal_token",
        "HIGH",
        ("CWE-798",),
        "Hardcoded GitLab personal access token",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20}\b"),
    ),
    (
        "fork.secrets.slack_bot_token",
        "HIGH",
        ("CWE-798",),
        "Hardcoded Slack bot token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    (
        "fork.secrets.anthropic_api_key",
        "HIGH",
        ("CWE-798",),
        "Hardcoded Anthropic API key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{40,}\b"),
    ),
    (
        "fork.secrets.openai_api_key",
        "HIGH",
        ("CWE-798",),
        "Hardcoded OpenAI-style API key",
        re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    ),
    (
        "fork.secrets.generic_jwt_in_binary",
        "MEDIUM",
        ("CWE-798",),
        "JWT-shaped string embedded in binary",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "fork.secrets.private_key_marker",
        "CRITICAL",
        ("CWE-321",),
        "Private key material embedded in binary",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"),
    ),
)


class StringsSecretsProvider:
    """Kind-agnostic string + secret scanner.

    `.supports(kind) -> True` for every kind — the scan is safe to run
    on a packed binary even if the structural providers would fail.
    """

    capability_name: str = "fork.strings.secrets"

    def supports(self, kind: ArtifactKind) -> bool:
        return True

    def run(self, blob: IngestedBlob, scan_ctx: object) -> list[ArtifactFinding]:
        try:
            raw = Path(blob.path).read_bytes()[:MAX_READ]
        except OSError:
            return []
        runs = extract_strings(raw)
        findings: list[ArtifactFinding] = []
        for template_id, severity, cwes, description, pattern in _PATTERNS:
            for run in runs:
                if pattern.search(run):
                    findings.append(
                        ArtifactFinding(
                            template_id=template_id,
                            severity=severity,
                            matched_at=f"strings://{blob.sha256}",
                            cwe_ids=cwes,
                            description=description,
                            evidence={
                                "pattern": template_id,
                                "redacted_sample": _redact(run, pattern),
                            },
                        )
                    )
                    break  # one hit per pattern is enough to flag
        return findings


def _redact(run: str, pattern: re.Pattern[str]) -> str:
    """Return the run with the matched secret replaced by [REDACTED]."""
    return pattern.sub("[REDACTED]", run)[:200]
