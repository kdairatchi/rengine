# [sidecar-ok: tools/<name>/client.py is the stock pattern for a shell tool wrapper]
"""Krait CLI wrapper — active injection scanner across 15 vuln classes.

Takes a list of URLs on stdin, runs krait with `--format jsonl -m all`,
and returns the raw stdout. The caller feeds the output to
`tools.krait.parser.parse_jsonl`.

Upstream: https://github.com/kdairatchi/krait — operator-authored, 21
async modules, confidence-scored output gated at >= 0.70. See krait's
own schemas/findings-v1.json for the emitted JSONL shape.
"""

from __future__ import annotations

from dataclasses import dataclass

from tools.runner import CLIToolRunner, OutputFormat, ToolNotFoundError
from tools.runner.models import CommandRecorder

KRAIT_BINARY = "krait"
DEFAULT_TIMEOUT = 1800  # krait fans out async; budget for ~5 min per 100 URLs


class KraitError(Exception):
    pass


@dataclass(frozen=True)
class Collected:
    stdout: str
    scanned: int


class KraitClient:
    """One krait subprocess per invocation; URLs via stdin."""

    def __init__(
        self,
        *,
        timeout: int = DEFAULT_TIMEOUT,
        proxy_url: str | None = None,
        recorder: CommandRecorder | None = None,
        extra_args: list[str] | None = None,
        modules: str = "all",
        max_concurrency: int = 30,
    ) -> None:
        self.timeout = timeout
        self.proxy_url = proxy_url
        self.recorder = recorder
        self.extra_args = extra_args or []
        self.modules = modules
        self.max_concurrency = max_concurrency

        try:
            self._runner = CLIToolRunner(
                KRAIT_BINARY, default_timeout=timeout,
            )
        except ToolNotFoundError as e:
            raise KraitError(str(e)) from e

    def scan(self, urls: list[str]) -> Collected:
        if not urls:
            return Collected(stdout="", scanned=0)

        # Positional target "-" reads one URL per line from stdin.
        args = [
            "-",
            "-m", self.modules,
            "--format", "jsonl",
            "-q",
            "--no-progress",
            "--no-color",
            "--max-concurrency", str(self.max_concurrency),
        ]
        if self.proxy_url:
            args += ["--proxy", self.proxy_url]

        result = self._runner.run(
            args=args,
            input_data=urls,
            use_stdin=True,
            use_output_file=False,
            output_format=OutputFormat.PLAIN,
            silent=True,
            recorder=self.recorder,
            tool=KRAIT_BINARY,
            extra_args=self.extra_args,
        )
        return Collected(stdout=result.output or "", scanned=len(urls))
