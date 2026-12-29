# [sidecar-ok: tools/<name>/client.py is the stock pattern for a shell tool wrapper]
"""paramspider wrapper — passive URL discovery with parameter decoration.

paramspider mines the Wayback Machine for URLs that carry query parameters
on the target domain. We feed it one domain at a time and collect its
stdout. Shares the CLIToolRunner scaffolding with the urlfinder wrapper
(archive provider), so recorder, proxy routing and timeout accounting are
consistent across archive-style providers.
"""

from __future__ import annotations

from dataclasses import dataclass

from tools.runner import CLIToolRunner, OutputFormat, ToolNotFoundError
from tools.runner.models import CommandRecorder

PARAMSPIDER_BINARY = "paramspider"
DEFAULT_TIMEOUT = 300
REQUEST_SECONDS = 120


class ParamspiderError(Exception):
    pass


@dataclass(frozen=True)
class Collected:
    urls: list[str]


class ParamspiderClient:
    """Wayback-mined URLs with ?param=value shape, one domain per call."""

    def __init__(
        self,
        *,
        timeout: int = REQUEST_SECONDS,
        proxy_url: str | None = None,
        recorder: CommandRecorder | None = None,
        extra_args: list[str] | None = None,
    ) -> None:
        self.timeout = timeout
        self.proxy_url = proxy_url
        self.recorder = recorder
        self.extra_args = extra_args or []

        try:
            self._runner = CLIToolRunner(
                PARAMSPIDER_BINARY,
                default_timeout=DEFAULT_TIMEOUT,
            )
        except ToolNotFoundError as e:
            raise ParamspiderError(str(e)) from e

    def collect(self, domain: str) -> Collected:
        # `-s` streams results to stdout. paramspider has no built-in timeout
        # flag; CLIToolRunner enforces default_timeout at the process level.
        args = ["-d", domain, "-s"]
        if self.proxy_url:
            args += ["--proxy", self.proxy_url]
        result = self._runner.run(
            args=args,
            use_output_file=False,
            output_format=OutputFormat.PLAIN,
            silent=True,
            recorder=self.recorder,
            tool=PARAMSPIDER_BINARY,
            extra_args=self.extra_args,
        )
        urls = [
            line.strip()
            for line in result.output_lines
            if line.strip() and "://" in line
        ]
        return Collected(urls=urls)
