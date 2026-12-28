"""Unit tests for RedroidContainer (lane 5a — lifecycle only, no Frida)."""

from __future__ import annotations

import asyncio
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from shared.services.android_runtime.container import (
    HostCheck,
    RedroidContainer,
    host_check,
)


class _FakeProc:
    def __init__(self, rc=0, stdout=b"", stderr=b""):
        self.returncode = rc
        self._out = stdout
        self._err = stderr

    async def communicate(self):
        return self._out, self._err

    async def wait(self):
        return self.returncode

    def kill(self):
        pass


def _run_async(coro):
    return asyncio.run(coro)


class Start(unittest.TestCase):
    def test_ok(self):
        ctl = RedroidContainer(
            image="redroid/redroid:test", skip_host_check=True
        )
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=_FakeProc(rc=0)),
        ):
            _run_async(ctl.start())
        self.assertEqual(ctl.status().state, "starting")
        self.assertIsNotNone(ctl.status().started_at)
        ev = ctl.drain_events()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["phase"], "start")
        self.assertTrue(ev[0]["ok"])

    def test_failure(self):
        ctl = RedroidContainer(
            image="redroid/redroid:test", skip_host_check=True
        )
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(
                return_value=_FakeProc(rc=125, stderr=b"no such image")
            ),
        ):
            with self.assertRaises(RuntimeError) as cm:
                _run_async(ctl.start())
        self.assertIn("docker run failed", str(cm.exception))
        self.assertEqual(ctl.status().state, "error")
        self.assertEqual(ctl.drain_events()[0]["phase"], "start")

    def test_preflight_blocks_when_binder_missing(self):
        """A host without binder fails start() before docker run — this
        distinguishes 'VPS can't run redroid' from 'Android booted slow'."""
        ctl = RedroidContainer(image="redroid/redroid:test")
        fake_hc = HostCheck(
            ok=False,
            missing=["no /dev/binder or /dev/binderfs"],
            message="host kernel is missing binder support — redroid will not boot",
        )
        run_mock = AsyncMock()
        with patch(
            "shared.services.android_runtime.container.host_check",
            return_value=fake_hc,
        ), patch(
            "asyncio.create_subprocess_exec", new=run_mock
        ):
            with self.assertRaises(RuntimeError) as cm:
                _run_async(ctl.start())
        self.assertIn("binder", str(cm.exception))
        self.assertEqual(ctl.status().state, "error")
        run_mock.assert_not_called()
        ev = ctl.drain_events()
        self.assertEqual(ev[0]["phase"], "preflight")
        self.assertFalse(ev[0]["ok"])

    def test_preflight_pass_records_event_then_starts(self):
        ctl = RedroidContainer(image="redroid/redroid:test")
        fake_hc = HostCheck(
            ok=True,
            signals=["found /dev/binder"],
            message="redroid can run here (found /dev/binder)",
        )
        with patch(
            "shared.services.android_runtime.container.host_check",
            return_value=fake_hc,
        ), patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=_FakeProc(rc=0)),
        ):
            _run_async(ctl.start())
        phases = [e["phase"] for e in ctl.drain_events()]
        self.assertEqual(phases, ["preflight", "start"])


class Preflight(unittest.TestCase):
    def test_env_bypass(self):
        """REDROID_SKIP_PREFLIGHT=1 yields an ok=True without probing
        the host at all."""
        import os as _os

        with patch.dict(
            _os.environ, {"REDROID_SKIP_PREFLIGHT": "1"}, clear=False
        ):
            got = host_check()
        self.assertTrue(got.ok)
        self.assertIn("preflight skipped", got.signals[0])

    def test_dev_binder_present(self):
        """/dev/binder present → ok=True with that signal."""
        import os as _os

        _os.environ.pop("REDROID_SKIP_PREFLIGHT", None)
        existing = Path("/tmp")  # we assert its string appears in the signal
        with patch(
            "shared.services.android_runtime.container._BINDER_DEV_PATH",
            existing,
        ):
            got = host_check()
        self.assertTrue(got.ok)
        self.assertTrue(any("/tmp" in s for s in got.signals))

    def test_all_probes_miss(self):
        """No /dev/binder, no module, no fs → ok=False with a helpful
        operator-facing message."""
        import os as _os

        _os.environ.pop("REDROID_SKIP_PREFLIGHT", None)
        no_such = Path("/tmp/absolutely_does_not_exist_" + uuid.uuid4().hex)
        with patch(
            "shared.services.android_runtime.container._BINDER_DEV_PATH",
            no_such,
        ), patch(
            "shared.services.android_runtime.container._BINDER_FS_DEV",
            no_such,
        ), patch(
            "shared.services.android_runtime.container._BINDER_MODULE_PATH",
            no_such,
        ), patch(
            "shared.services.android_runtime.container._BINDER_FS_PATH",
            no_such,
        ):
            got = host_check()
        self.assertFalse(got.ok)
        self.assertIn("CONFIG_ANDROID_BINDER_IPC", got.message)
        self.assertIn("REDROID_SKIP_PREFLIGHT", got.message)


class WaitReady(unittest.TestCase):
    def test_boots(self):
        ctl = RedroidContainer(
            image="redroid/redroid:test",
            boot_timeout_sec=5,
            skip_host_check=True,
        )
        # First call: adb wait-for-device → rc 0.
        # Then two boot polls: "0", "1".
        procs = [
            _FakeProc(rc=0),  # wait-for-device
            _FakeProc(rc=0, stdout=b"0\n"),
            _FakeProc(rc=0, stdout=b"1\n"),
        ]
        # Patch sleep so the loop runs fast.
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(side_effect=procs),
        ), patch(
            "asyncio.sleep", new=AsyncMock(return_value=None)
        ):
            _run_async(ctl.wait_ready())
        self.assertEqual(ctl.status().state, "ready")
        self.assertIsNotNone(ctl.status().boot_completed_at)
        events = ctl.drain_events()
        phases = [e["phase"] for e in events]
        # Only one wait_ready event (success). _adb() is private and does
        # not emit — public adb() does. Keeping internal polls quiet
        # avoids log flooding.
        self.assertEqual(phases.count("wait_ready"), 1)
        self.assertTrue(events[-1]["ok"])

    def test_boot_timeout(self):
        ctl = RedroidContainer(
            image="redroid/redroid:test", boot_timeout_sec=0.01
        )
        # wait-for-device ok, then always rc 0 but stdout "0".
        wait_proc = _FakeProc(rc=0)
        getprop_proc = _FakeProc(rc=0, stdout=b"0\n")

        procs_iter = iter([wait_proc, getprop_proc])

        async def _next_proc(*_a, **_kw):
            try:
                return next(procs_iter)
            except StopIteration:
                return _FakeProc(rc=0, stdout=b"0\n")

        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(side_effect=_next_proc),
        ), patch(
            "asyncio.sleep", new=AsyncMock(return_value=None)
        ):
            with self.assertRaises(RuntimeError) as cm:
                _run_async(ctl.wait_ready())
        self.assertIn("boot_completed", str(cm.exception))
        self.assertEqual(ctl.status().state, "error")

    def test_wait_for_device_fails(self):
        ctl = RedroidContainer(
            image="redroid/redroid:test", boot_timeout_sec=2
        )
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(
                return_value=_FakeProc(rc=1, stderr=b"adb: no device")
            ),
        ):
            with self.assertRaises(RuntimeError) as cm:
                _run_async(ctl.wait_ready())
        self.assertIn("adb wait-for-device", str(cm.exception))


class AdbAndLogs(unittest.TestCase):
    def test_adb_returns_tuple(self):
        ctl = RedroidContainer(image="redroid/redroid:test")
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(
                return_value=_FakeProc(rc=0, stdout=b"ok\n")
            ),
        ):
            rc, out, err = _run_async(
                ctl.adb(["shell", "echo", "ok"])
            )
        self.assertEqual(rc, 0)
        self.assertEqual(out, "ok\n")
        self.assertEqual(err, "")

    def test_logs(self):
        ctl = RedroidContainer(image="redroid/redroid:test")
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(
                return_value=_FakeProc(rc=0, stdout=b"line1\nline2\n")
            ),
        ):
            got = _run_async(ctl.logs(tail=50))
        self.assertIn("line1", got)
        self.assertEqual(ctl.drain_events()[0]["phase"], "logs")


class Stop(unittest.TestCase):
    def test_ok(self):
        ctl = RedroidContainer(image="redroid/redroid:test")
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=_FakeProc(rc=0)),
        ):
            _run_async(ctl.stop())
        self.assertEqual(ctl.status().state, "stopped")

    def test_stop_is_best_effort(self):
        """stop() never raises — a dead container must not break
        cleanup."""
        ctl = RedroidContainer(image="redroid/redroid:test")
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(
                return_value=_FakeProc(rc=1, stderr=b"no such container")
            ),
        ):
            _run_async(ctl.stop())  # does not raise
        self.assertEqual(ctl.status().state, "error")


class CopyIn(unittest.TestCase):
    def test_ok(self):
        ctl = RedroidContainer(image="redroid/redroid:test")
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=_FakeProc(rc=0)),
        ):
            _run_async(ctl.copy_in(Path("/tmp/app.apk"), "/tmp/app.apk"))
        ev = ctl.drain_events()
        self.assertEqual(ev[0]["phase"], "adb")
        self.assertTrue(ev[0]["ok"])

    def test_failure_raises(self):
        ctl = RedroidContainer(image="redroid/redroid:test")
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(
                return_value=_FakeProc(rc=1, stderr=b"no such file")
            ),
        ):
            with self.assertRaises(RuntimeError):
                _run_async(
                    ctl.copy_in(Path("/tmp/app.apk"), "/tmp/app.apk")
                )


class EventsDraining(unittest.TestCase):
    def test_drain_clears(self):
        ctl = RedroidContainer(
            image="redroid/redroid:test", skip_host_check=True
        )
        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=_FakeProc(rc=0)),
        ):
            _run_async(ctl.start())
        first = ctl.drain_events()
        second = ctl.drain_events()
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 0)


class ExecTimeout(unittest.TestCase):
    def test_timeout_returns_124(self):
        ctl = RedroidContainer(image="redroid/redroid:test")

        class HangingProc:
            returncode = None

            async def communicate(self):
                raise asyncio.TimeoutError()

            def kill(self):
                pass

            async def wait(self):
                return 137

        with patch(
            "asyncio.create_subprocess_exec",
            new=AsyncMock(return_value=HangingProc()),
        ), patch(
            "asyncio.wait_for",
            new=AsyncMock(side_effect=asyncio.TimeoutError()),
        ):
            rc, out, err = _run_async(
                ctl._exec(["docker", "stuck"], timeout=0.1)
            )
        self.assertEqual(rc, 124)
        self.assertIn("timed out", err)


if __name__ == "__main__":
    unittest.main()
