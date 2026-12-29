# [sidecar-ok: tools/<name>/client.py is the stock pattern for a shell tool wrapper]
"""Rustscan wrapper — fast Rust-based TCP port sweeper.

Produces the same `{ip, port}` record shape as NaabuClient so callers
can swap backends via a single config knob. Intentionally lean —
rustscan does one thing (find open ports fast); NaabuClient still
owns the full service-detection + banner path.

Upstream: https://github.com/RustScan/RustScan
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tools.runner import CLIToolRunner, OutputFormat, ToolNotFoundError
from tools.runner.models import CommandRecorder

RUSTSCAN_BINARY = "rustscan"
DEFAULT_TIMEOUT = 1800


class RustscanError(Exception):
    pass


@dataclass
class RustscanOptions:
    batch_size: int = 4500
    timeout_ms: int = 1500
    tries: int = 1
    ulimit: int = 5000
    proxy_url: str | None = None
    extra_args: list[str] = field(default_factory=list)


_GREP_RE = re.compile(r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s*->\s*\[(?P<ports>[^\]]+)\]")


class RustscanClient:
    """Fast open-port sweep. Greppable output parsed into {ip, port} rows."""

    def __init__(
        self,
        *,
        options: RustscanOptions | None = None,
        recorder: CommandRecorder | None = None,
    ) -> None:
        self.options = options or RustscanOptions()
        self.recorder = recorder
        try:
            self._runner = CLIToolRunner(
                RUSTSCAN_BINARY, default_timeout=DEFAULT_TIMEOUT,
            )
        except ToolNotFoundError as e:
            raise RustscanError(str(e)) from e

    def scan(self, ips: list[str], port_flags: list[str]) -> list[dict]:
        """Open-port sweep across every ip × every port. Returns naabu-shaped rows."""
        if not ips:
            return []

        args = [
            "-a", ",".join(ips),
            "--no-banner",
            "-g",  # greppable — single-line per host output
            "--no-config",
            "-b", str(self.options.batch_size),
            "-t", str(self.options.timeout_ms),
            "--tries", str(self.options.tries),
            "-u", str(self.options.ulimit),
            "--accessible",
        ]
        # Translate naabu-style port flags ("-p 80,443" / "-top-ports 1000")
        # into rustscan equivalents.
        if port_flags:
            args += _translate_port_flags(port_flags)

        result = self._runner.run(
            args=args,
            use_output_file=False,
            output_format=OutputFormat.PLAIN,
            silent=True,
            recorder=self.recorder,
            tool=RUSTSCAN_BINARY,
            extra_args=self.options.extra_args,
        )
        return list(_parse_greppable(result.output or ""))


def _translate_port_flags(flags: list[str]) -> list[str]:
    """`-p 80,443` → same; `-top-ports 1000` → `-r 1-1000` fallback."""
    out: list[str] = []
    i = 0
    while i < len(flags):
        flag = flags[i]
        if flag in ("-p", "--ports") and i + 1 < len(flags):
            out += ["-p", flags[i + 1]]
            i += 2
            continue
        if flag == "-top-ports" and i + 1 < len(flags):
            n = flags[i + 1].strip()
            if n.isdigit():
                out += ["-r", f"1-{n}"]
            i += 2
            continue
        # Pass unknown flags through — rustscan may accept them.
        out.append(flag)
        i += 1
    return out


def _parse_greppable(output: str):
    """Rustscan -g line: `1.2.3.4 -> [22,80,443]`. Yield {ip, port} rows."""
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _GREP_RE.match(line)
        if not match:
            continue
        ip = match.group("ip")
        for raw in match.group("ports").split(","):
            raw = raw.strip()
            if raw.isdigit():
                port = int(raw)
                if 0 < port <= 65535:
                    yield {"ip": ip, "port": port}
