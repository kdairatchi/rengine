#!/usr/bin/env python3
"""Follow a live Android dynamic-analysis run over the stock SSE stream.

Lane 13 (kda fork). Stdlib only — mirrors scripts/connector_e2e.py.

Usage:
    RENGINE_API=http://localhost:8000/api/v1 \\
    RENGINE_TOKEN=<bearer> \\
    python3 scripts/android_follow.py <run_id> [--raw]

Resolves the run's project_id, subscribes to the project SSE channel,
filters for `android_run_message` events scoped to this run, and prints
one JSON line per message to stdout. Exits 0 when the run reaches a
terminal state (succeeded / failed), 2 on network error, 3 on auth
failure, or 4 on an unknown run.

Flags:
    --raw     Emit the full SSE event frame instead of just the inner
              frida message (useful for debugging the bus).
    --until-finished
              After the run reaches terminal state, wait for the
              remaining in-flight messages to drain, then exit.
              Default: exit as soon as the run row flips to terminal.

Not a scanner, not a probe — it's a subscriber. The server already
publishes these events for every live Android run (lane 10); this just
tails them.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

BASE = os.environ.get("RENGINE_API", "http://localhost:8000/api/v1")
TOKEN = os.environ.get("RENGINE_TOKEN", "")
TIMEOUT = float(os.environ.get("RENGINE_SSE_TIMEOUT", "60"))
POLL_INTERVAL = 2.0

TERMINAL_STATES = ("succeeded", "failed")


def _headers() -> dict[str, str]:
    h = {"Accept": "application/json"}
    if TOKEN:
        h["Authorization"] = f"Bearer {TOKEN}"
    return h


def _get_run(run_id: str) -> dict:
    req = urllib.request.Request(
        f"{BASE}/artifacts/android/scans/{run_id}",
        headers=_headers(),
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read())


def _event_frames(project_id: str):
    """Yield parsed `event: message\\ndata: {…}` frames from the server."""
    url = f"{BASE}/events/stream?channels=project:{project_id}"
    # SSE frames need a long-lived GET; the server sends heartbeats so a
    # 60s timeout per read cycle is fine.
    headers = _headers()
    headers["Accept"] = "text/event-stream"
    req = urllib.request.Request(url, headers=headers)
    ctx = ssl.create_default_context() if url.startswith("https") else None
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as resp:
        buf = b""
        for raw in resp:
            if not raw:
                continue
            buf += raw
            # SSE frames end on an empty line (two consecutive newlines).
            while b"\n\n" in buf:
                frame, buf = buf.split(b"\n\n", 1)
                yield _parse_frame(frame.decode("utf-8", errors="replace"))


def _parse_frame(frame: str) -> dict | None:
    event = None
    data_parts: list[str] = []
    for line in frame.splitlines():
        if line.startswith("event:"):
            event = line[len("event:") :].strip()
        elif line.startswith("data:"):
            data_parts.append(line[len("data:") :].strip())
    if event != "message" or not data_parts:
        return None
    try:
        return json.loads("".join(data_parts))
    except json.JSONDecodeError:
        return None


def _is_terminal(state: str) -> bool:
    return state in TERMINAL_STATES


def _emit(payload: dict, *, raw: bool) -> None:
    if raw:
        sys.stdout.write(json.dumps(payload) + "\n")
    else:
        inner = (payload.get("data") or {}).get("msg", payload)
        sys.stdout.write(json.dumps(inner) + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("run_id")
    ap.add_argument("--raw", action="store_true")
    ap.add_argument("--until-finished", action="store_true")
    args = ap.parse_args(argv)

    if not TOKEN:
        print("error: set RENGINE_TOKEN", file=sys.stderr)
        return 3

    try:
        row = _get_run(args.run_id)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            print(f"error: no such run {args.run_id}", file=sys.stderr)
            return 4
        if exc.code in (401, 403):
            print(f"error: auth failed: {exc.code}", file=sys.stderr)
            return 3
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except urllib.error.URLError as exc:
        print(f"error: {exc.reason}", file=sys.stderr)
        return 2

    project_id = row.get("project_id")
    if not project_id:
        print(
            f"error: run {args.run_id} has no project_id (orphan — the "
            "worker cannot broadcast its messages)",
            file=sys.stderr,
        )
        return 4

    state = row.get("state", "")
    if _is_terminal(state) and not args.until_finished:
        print(
            f"info: run is already {state}; nothing to follow. "
            "Pass --until-finished to drain any trailing messages.",
            file=sys.stderr,
        )
        return 0

    print(
        f"info: following run={args.run_id} project={project_id} state={state}",
        file=sys.stderr,
    )

    last_state_check = time.monotonic()
    try:
        for payload in _event_frames(project_id):
            if payload is None:
                continue
            if payload.get("type") != "android_run_message":
                continue
            data = payload.get("data") or {}
            if data.get("run_id") != args.run_id:
                continue
            _emit(payload, raw=args.raw)

            # Every POLL_INTERVAL seconds, peek at the run row — if it
            # has reached a terminal state and --until-finished is off,
            # exit.
            now = time.monotonic()
            if now - last_state_check >= POLL_INTERVAL:
                last_state_check = now
                try:
                    row = _get_run(args.run_id)
                    if _is_terminal(row.get("state", "")):
                        if not args.until_finished:
                            return 0
                except urllib.error.URLError:
                    pass  # transient, keep following
    except KeyboardInterrupt:
        return 0
    except urllib.error.URLError as exc:
        print(f"error: sse disconnected: {exc.reason}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
