"""Unit tests for FridaStreamRunner + messages_to_findings (lane 5c).

Mocks the container so there's no docker/adb. Harness execution is
mocked — the test host doesn't have frida-python inside a redroid
container, that's fine; we only test the wiring.
"""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from shared.services.android_runtime.frida_stream import (
    FridaStreamRunner,
    FridaStreamUnavailable,
    HARNESS_SCRIPT,
    StreamMode,
    _parse_mode,
    messages_to_findings,
)


def _run(coro):
    return asyncio.run(coro)


class _FakeCtl:
    def __init__(self, *, preflight_rc: int = 0, logcat: str = ""):
        self._preflight_rc = preflight_rc
        self._logcat = logcat
        self.name = "fake-ctr"
        self.copies: list = []

    async def adb(self, args, *, timeout=60):
        if args and args[0] == "shell" and args[1:3] == ["which", "python3"]:
            return 0, "/usr/bin/python3\n", ""
        if args and args[0] == "logcat":
            return 0, self._logcat, ""
        return 0, "", ""

    async def copy_in(self, src, dest):
        self.copies.append((str(src), dest))


class HarnessStaging(unittest.TestCase):
    def test_ensure_harness_writes_and_copies(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl)
        with tempfile.TemporaryDirectory() as td:
            got = _run(r.ensure_harness(Path(td)))
        self.assertEqual(got, "/tmp/frida_harness.py")
        self.assertEqual(len(ctl.copies), 1)
        src, dest = ctl.copies[0]
        self.assertTrue(src.endswith("frida_harness.py"))
        self.assertEqual(dest, "/tmp/frida_harness.py")
        self.assertIn("get_usb_device", HARNESS_SCRIPT)
        self.assertIn('json.dump', HARNESS_SCRIPT)


class Preflight(unittest.TestCase):
    def test_unavailable_when_frida_missing(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl)
        with patch.object(
            r,
            "_exec_in_container",
            new=AsyncMock(return_value=(1, "", "ModuleNotFoundError: frida")),
        ):
            with self.assertRaises(FridaStreamUnavailable) as cm:
                _run(r.preflight())
        self.assertEqual(cm.exception.code, "frida.worker_deps_missing")

    def test_passes_when_frida_present(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl)
        with patch.object(
            r,
            "_exec_in_container",
            new=AsyncMock(return_value=(0, "17.32.1\n", "")),
        ):
            _run(r.preflight())  # no raise


class RunScript(unittest.TestCase):
    def test_happy_path_parses_json(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl, budget_sec=1.0)
        payload = {
            "messages": [
                {
                    "type": "send",
                    "payload": {
                        "title": "cleartext http",
                        "severity": "medium",
                        "category": "apk.runtime.cleartext_http",
                        "description": "http://foo",
                        "evidence": {"url": "http://foo"},
                    },
                    "_ts": 1_735_000_000.0,
                }
            ],
            "errors": [],
        }

        async def _fake_exec(argv, *, timeout=30):
            if argv[0] == "cat":
                return 0, json.dumps(payload), ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as td:
            with patch.object(
                r, "_exec_in_container", new=AsyncMock(side_effect=_fake_exec)
            ):
                result = _run(
                    r.run_script(
                        script_name="cleartext_http",
                        script_source="/* js */",
                        package_name="com.example",
                        host_tmpdir=Path(td),
                        harness_in_container="/tmp/frida_harness.py",
                    )
                )
        self.assertEqual(len(result.messages), 1)
        self.assertEqual(result.messages[0]["payload"]["title"], "cleartext http")

    def test_nonzero_exit_still_reads_partial(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl, budget_sec=1.0)
        payload = {
            "messages": [],
            "errors": [{"type": "error", "description": "boom"}],
            "fatal": "device vanished",
        }

        async def _fake_exec(argv, *, timeout=30):
            if argv[0] == "cat":
                return 0, json.dumps(payload), ""
            return 2, "", "harness exit 2"

        with tempfile.TemporaryDirectory() as td:
            with patch.object(
                r, "_exec_in_container", new=AsyncMock(side_effect=_fake_exec)
            ):
                result = _run(
                    r.run_script(
                        script_name="x",
                        script_source="/* js */",
                        package_name="com.example",
                        host_tmpdir=Path(td),
                        harness_in_container="/tmp/frida_harness.py",
                    )
                )
        # fatal appended to errors as its own entry
        self.assertTrue(any(e.get("type") == "fatal" for e in result.errors))

    def test_missing_output_returns_empty(self):
        """If the harness never wrote the JSON (crashed before), we
        don't blow up — we return an empty result."""
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl, budget_sec=1.0)

        async def _fake_exec(argv, *, timeout=30):
            if argv[0] == "cat":
                return 1, "", "no such file"
            return 2, "", "harness exit 2"

        with tempfile.TemporaryDirectory() as td:
            with patch.object(
                r, "_exec_in_container", new=AsyncMock(side_effect=_fake_exec)
            ):
                result = _run(
                    r.run_script(
                        script_name="x",
                        script_source="/* js */",
                        package_name="com.example",
                        host_tmpdir=Path(td),
                        harness_in_container="/tmp/frida_harness.py",
                    )
                )
        self.assertEqual(result.messages, [])


class Logcat(unittest.TestCase):
    def test_capture_and_clip(self):
        huge = "line " * 50_000
        ctl = _FakeCtl(logcat=huge)
        r = FridaStreamRunner(ctl)
        got = _run(r.collect_logcat())
        # Clipped to <=80KB
        self.assertLessEqual(len(got), 80_000)
        self.assertIn("line", got)


class MessagesToFindings(unittest.TestCase):
    def test_structured_sends_become_findings(self):
        msgs = [
            {
                "type": "send",
                "payload": {
                    "title": "cleartext http",
                    "severity": "medium",
                    "category": "apk.runtime.cleartext_http",
                    "description": "http://foo",
                    "evidence": {"url": "http://foo"},
                },
                "_ts": 1_735_000_000.0,
            },
            {
                "type": "send",
                "payload": {
                    "title": "sensitive log",
                    "severity": "low",
                    "category": "apk.runtime.sensitive_log",
                },
            },
        ]
        got = messages_to_findings(
            script_name="cleartext_http",
            messages=msgs,
            errors=[],
            logcat_tail="",
        )
        # 2 structured + 1 meta
        self.assertEqual(len(got), 3)
        titles = [f.title for f in got[:2]]
        self.assertIn("cleartext http", titles)
        self.assertIn("sensitive log", titles)
        self.assertEqual(got[-1].category, "meta.frida_run")

    def test_unstructured_bundled_in_meta(self):
        msgs = [
            {"type": "send", "payload": "raw string"},
            {"type": "log", "level": "info", "payload": "hello"},
        ]
        got = messages_to_findings(
            script_name="x",
            messages=msgs,
            errors=[],
            logcat_tail="",
        )
        self.assertEqual(len(got), 1)  # meta only
        meta = got[0]
        self.assertEqual(meta.category, "meta.frida_run")
        self.assertEqual(
            len(meta.evidence["unstructured_messages"]), 2
        )

    def test_errors_in_meta(self):
        got = messages_to_findings(
            script_name="x",
            messages=[],
            errors=[{"type": "error", "description": "boom"}],
            logcat_tail="",
        )
        self.assertEqual(got[-1].severity, "low")  # non-info on errors
        self.assertEqual(len(got[-1].evidence["errors"]), 1)

    def test_bad_severity_normalized(self):
        msgs = [
            {
                "type": "send",
                "payload": {
                    "title": "x",
                    "severity": "APOCALYPTIC",  # not a canonical level
                    "category": "frida.event",
                },
            }
        ]
        got = messages_to_findings(
            script_name="x", messages=msgs, errors=[], logcat_tail=""
        )
        self.assertEqual(got[0].severity, "unknown")

    def test_oversized_payload_clipped(self):
        big = "a" * (64 * 1024)
        msgs = [
            {
                "type": "send",
                "payload": {
                    "title": "big",
                    "severity": "low",
                    "category": "frida.event",
                    "evidence": {"blob": big},
                },
            }
        ]
        got = messages_to_findings(
            script_name="x", messages=msgs, errors=[], logcat_tail=""
        )
        self.assertTrue(
            got[0].evidence["payload"].get("_clipped", False)
            or len(json.dumps(got[0].evidence["payload"])) <= 32_768 + 500
        )

    def test_logcat_included_in_meta(self):
        got = messages_to_findings(
            script_name="x",
            messages=[],
            errors=[],
            logcat_tail="E logcat line 1\nE logcat line 2\n",
        )
        self.assertIn("logcat line", got[-1].evidence["logcat_tail"])


class ModeParse(unittest.TestCase):
    def test_default_is_batch(self):
        self.assertEqual(_parse_mode(None), StreamMode.BATCH)
        self.assertEqual(_parse_mode(""), StreamMode.BATCH)

    def test_live(self):
        self.assertEqual(_parse_mode("live"), StreamMode.LIVE)
        self.assertEqual(_parse_mode("LIVE"), StreamMode.LIVE)

    def test_unknown_defaults_to_batch(self):
        self.assertEqual(_parse_mode("warp"), StreamMode.BATCH)


class LiveMode(unittest.TestCase):
    def test_live_mode_allocates_queue(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl, mode=StreamMode.LIVE)
        self.assertIs(r.mode, StreamMode.LIVE)
        self.assertIsNotNone(r.live_queue)

    def test_batch_mode_no_queue(self):
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl, mode=StreamMode.BATCH)
        self.assertIsNone(r.live_queue)

    def test_caller_supplied_queue_is_used(self):
        ctl = _FakeCtl()
        import asyncio as _asyncio

        q = _asyncio.Queue()
        r = FridaStreamRunner(ctl, mode=StreamMode.LIVE, live_queue=q)
        self.assertIs(r.live_queue, q)

    def test_harness_script_accepts_mode_arg(self):
        """Regression: the harness must take `mode` as sys.argv[5]
        and only touch the live JSONL in live mode."""
        self.assertIn('argv[4] if len(argv) > 4 else "batch"', HARNESS_SCRIPT)
        self.assertIn('live_path = out_path + ".live.jsonl"', HARNESS_SCRIPT)
        self.assertIn(
            'live_f = open(live_path, "a", encoding="utf-8", buffering=1) if mode == "live" else None',
            HARNESS_SCRIPT,
        )

    def test_live_mode_queue_drains_end_signal(self):
        """When the harness subprocess finishes, the runner must push
        None onto the queue so `async for msg in queue` consumers
        exit cleanly."""
        ctl = _FakeCtl()
        r = FridaStreamRunner(ctl, mode=StreamMode.LIVE, budget_sec=0.1)

        async def _fake_exec(argv, *, timeout=30):
            if argv[0] == "cat":
                return 0, '{"messages": [], "errors": []}', ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as td:
            with patch.object(
                r, "_exec_in_container", new=AsyncMock(side_effect=_fake_exec)
            ), patch.object(
                r, "_tail_jsonl", new=AsyncMock(return_value=None)
            ):
                _run(
                    r.run_script(
                        script_name="x",
                        script_source="/* js */",
                        package_name="com.example",
                        host_tmpdir=Path(td),
                        harness_in_container="/tmp/frida_harness.py",
                    )
                )
        # Queue must contain exactly one end-of-stream sentinel.
        self.assertEqual(r.live_queue.qsize(), 1)
        self.assertIsNone(r.live_queue.get_nowait())


if __name__ == "__main__":
    unittest.main()
