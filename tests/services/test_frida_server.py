"""Unit tests for FridaProvisioner (lane 5b).

Mocks RedroidContainer so there's no docker / adb on this host.
"""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from shared.services.android_runtime.frida_server import (
    FridaProvisioner,
    FridaProvisionError,
    _FALLBACK_VERSION,
    _default_version,
    abi_to_frida,
)


def _run(coro):
    return asyncio.run(coro)


class _FakeCtl:
    """Just enough RedroidContainer surface for the provisioner."""

    def __init__(self, adb_responses=None, copy_in_ok=True):
        self._adb_responses = adb_responses or {}
        self._copy_in_ok = copy_in_ok
        self.copies: list[tuple[str, str]] = []
        self.adb_calls: list[list[str]] = []
        self.name = "fake-ctr"

    async def adb(self, args, *, timeout=60):
        self.adb_calls.append(list(args))
        # Match registered responses by prefix: longest matching
        # prefix wins. Lets a test say "any `push ...` returns 1".
        best_key: tuple | None = None
        for key in self._adb_responses:
            if tuple(args[: len(key)]) == tuple(key):
                if best_key is None or len(key) > len(best_key):
                    best_key = key
        if best_key is None:
            return 0, "", ""
        return self._adb_responses[best_key]

    async def copy_in(self, src, dest):
        self.copies.append((str(src), dest))
        if not self._copy_in_ok:
            raise RuntimeError("copy failed")


def _tmp_operator_dir(version: str, abi: str) -> Path:
    d = Path(tempfile.mkdtemp(prefix="frida-op-"))
    name = f"frida-server-{version}-android-{abi}"
    (d / name).write_bytes(b"ELF-fake")
    return d


class VersionResolution(unittest.TestCase):
    """Env override > installed-client auto-detect > pinned fallback.
    Stale fallback = cryptic server/client protocol error, so this
    ladder matters."""

    def test_env_override_wins(self):
        with patch.dict(
            __import__("os").environ,
            {"FRIDA_SERVER_VERSION": "17.9.1"},
            clear=False,
        ):
            self.assertEqual(_default_version(), "17.9.1")

    def test_detects_installed_client(self):
        import os as _os

        _os.environ.pop("FRIDA_SERVER_VERSION", None)
        with patch(
            "shared.services.android_runtime.frida_server._detect_frida_client_version",
            return_value="17.32.0",
        ):
            self.assertEqual(_default_version(), "17.32.0")

    def test_falls_through_to_pinned(self):
        import os as _os

        _os.environ.pop("FRIDA_SERVER_VERSION", None)
        with patch(
            "shared.services.android_runtime.frida_server._detect_frida_client_version",
            return_value=None,
        ):
            self.assertEqual(_default_version(), _FALLBACK_VERSION)

    def test_fallback_is_a_17x(self):
        """Guard against a future refactor silently reintroducing a
        stale fallback."""
        major = int(_FALLBACK_VERSION.split(".")[0])
        self.assertGreaterEqual(major, 17)


class AbiMap(unittest.TestCase):
    def test_known(self):
        self.assertEqual(abi_to_frida("arm64-v8a"), "arm64")
        self.assertEqual(abi_to_frida("x86_64"), "x86_64")
        self.assertEqual(abi_to_frida("armeabi-v7a"), "arm")

    def test_unknown(self):
        self.assertIsNone(abi_to_frida("sparc"))


class AbiDetect(unittest.TestCase):
    def test_arm64(self):
        ctl = _FakeCtl(
            adb_responses={
                ("shell", "getprop", "ro.product.cpu.abi"): (0, "arm64-v8a\n", ""),
            }
        )
        p = FridaProvisioner(
            ctl, version="16.5.9", operator_dir=_tmp_operator_dir("16.5.9", "arm64"),
            cache_dir=Path("/tmp/no-cache"), allow_download=False,
        )
        got = _run(p._detect_abi())
        self.assertEqual(got, "arm64-v8a")

    def test_unsupported(self):
        ctl = _FakeCtl(
            adb_responses={
                ("shell", "getprop", "ro.product.cpu.abi"): (0, "sparc\n", ""),
            }
        )
        p = FridaProvisioner(
            ctl, operator_dir=Path("/tmp/none"),
            cache_dir=Path("/tmp/no-cache"), allow_download=False,
        )
        with self.assertRaises(FridaProvisionError) as cm:
            _run(p._detect_abi())
        self.assertEqual(cm.exception.code, "frida.unsupported_abi")

    def test_probe_rc_nonzero(self):
        ctl = _FakeCtl(
            adb_responses={
                ("shell", "getprop", "ro.product.cpu.abi"): (1, "", "adb: no device"),
            }
        )
        p = FridaProvisioner(ctl, operator_dir=Path("/tmp/none"),
                             cache_dir=Path("/tmp/no-cache"), allow_download=False)
        with self.assertRaises(FridaProvisionError) as cm:
            _run(p._detect_abi())
        self.assertEqual(cm.exception.code, "frida.abi_probe_failed")


class ResolveBinary(unittest.TestCase):
    def test_operator_dir_wins(self):
        op = _tmp_operator_dir("16.5.9", "arm64")
        p = FridaProvisioner(
            _FakeCtl(), version="16.5.9",
            operator_dir=op,
            cache_dir=Path(tempfile.mkdtemp()),
            allow_download=False,
        )
        path, source = p._resolve_binary("arm64-v8a")
        self.assertEqual(source, "operator_dir")
        self.assertEqual(path.parent, op)

    def test_cache_fallback(self):
        op = Path(tempfile.mkdtemp())  # empty
        cache = Path(tempfile.mkdtemp())
        (cache / "frida-server-16.5.9-android-x86_64").write_bytes(b"ELF")
        p = FridaProvisioner(
            _FakeCtl(), version="16.5.9",
            operator_dir=op, cache_dir=cache, allow_download=False,
        )
        path, source = p._resolve_binary("x86_64")
        self.assertEqual(source, "cache")

    def test_missing_binary_no_download(self):
        op = Path(tempfile.mkdtemp())
        cache = Path(tempfile.mkdtemp())
        p = FridaProvisioner(
            _FakeCtl(), version="16.5.9",
            operator_dir=op, cache_dir=cache, allow_download=False,
        )
        with self.assertRaises(FridaProvisionError) as cm:
            p._resolve_binary("arm64-v8a")
        self.assertEqual(cm.exception.code, "frida.binary_missing")
        self.assertIn("FRIDA_SERVER_ALLOW_DOWNLOAD", cm.exception.detail)

    def test_download_oversize_rejected(self):
        """Opt-in download is capped so a hostile mirror can't blow
        memory."""
        import lzma as _lzma

        op = Path(tempfile.mkdtemp())
        cache = Path(tempfile.mkdtemp())
        p = FridaProvisioner(
            _FakeCtl(), version="16.5.9",
            operator_dir=op, cache_dir=cache, allow_download=True,
        )

        # Oversize response — 200MB + 1
        class _Resp:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                return False

            def read(self, cap):
                return b"\x00" * cap  # exactly cap+1 since cap param is cap+1

        with patch(
            "urllib.request.urlopen", return_value=_Resp()
        ):
            with self.assertRaises(FridaProvisionError) as cm:
                p._resolve_binary("arm64-v8a")
        self.assertEqual(cm.exception.code, "frida.download_oversize")


class PushAndStart(unittest.TestCase):
    def test_happy_path(self):
        # adb push ok, chmod ok, start ok, pidof returns pid
        ctl = _FakeCtl(
            adb_responses={
                ("push",): (0, "", ""),
                ("shell", "chmod"): (0, "", ""),
                ("shell", "sh"): (0, "", ""),
                ("shell", "pidof", "frida-server"): (0, "12345\n", ""),
            }
        )
        op = _tmp_operator_dir("16.5.9", "arm64")
        p = FridaProvisioner(
            ctl, version="16.5.9",
            operator_dir=op, cache_dir=Path(tempfile.mkdtemp()),
            allow_download=False,
        )
        with patch("asyncio.sleep", new=AsyncMock(return_value=None)):
            pid = _run(p._push_and_start(op / "frida-server-16.5.9-android-arm64"))
        self.assertEqual(pid, "12345")
        self.assertEqual(len(ctl.copies), 1)
        # adb push + chmod + nohup + at least one pidof
        self.assertTrue(len(ctl.adb_calls) >= 4)

    def test_push_fail(self):
        ctl = _FakeCtl(
            adb_responses={
                ("push",): (1, "", "adb: cannot write"),
            }
        )
        op = _tmp_operator_dir("16.5.9", "arm64")
        p = FridaProvisioner(
            ctl, operator_dir=op, cache_dir=Path("/tmp/none"),
            allow_download=False,
        )
        with self.assertRaises(FridaProvisionError) as cm:
            _run(p._push_and_start(op / "frida-server-16.5.9-android-arm64"))
        self.assertEqual(cm.exception.code, "frida.push_failed")

    def test_pidof_never_returns(self):
        ctl = _FakeCtl(
            adb_responses={
                ("push",): (0, "", ""),
                ("shell", "chmod"): (0, "", ""),
                ("shell", "sh"): (0, "", ""),
                ("shell", "pidof", "frida-server"): (1, "", ""),
            }
        )
        op = _tmp_operator_dir("16.5.9", "arm64")
        p = FridaProvisioner(
            ctl, operator_dir=op, cache_dir=Path("/tmp/none"),
            allow_download=False,
        )
        with patch("asyncio.sleep", new=AsyncMock(return_value=None)):
            with self.assertRaises(FridaProvisionError) as cm:
                _run(p._push_and_start(op / "frida-server-16.5.9-android-arm64"))
        self.assertEqual(cm.exception.code, "frida.not_running")


class EnsureRunning(unittest.TestCase):
    def test_full_happy_path(self):
        ctl = _FakeCtl(
            adb_responses={
                ("shell", "getprop", "ro.product.cpu.abi"): (0, "arm64-v8a\n", ""),
                ("push",): (0, "", ""),
                ("shell", "chmod"): (0, "", ""),
                ("shell", "sh"): (0, "", ""),
                ("shell", "pidof", "frida-server"): (0, "9999", ""),
            }
        )
        op = _tmp_operator_dir("16.5.9", "arm64")
        p = FridaProvisioner(
            ctl, version="16.5.9",
            operator_dir=op, cache_dir=Path(tempfile.mkdtemp()),
            allow_download=False,
        )
        with patch("asyncio.sleep", new=AsyncMock(return_value=None)):
            got = _run(p.ensure_running())
        self.assertEqual(got.version, "16.5.9")
        self.assertEqual(got.abi, "arm64-v8a")
        self.assertEqual(got.pid, "9999")
        self.assertEqual(got.source, "operator_dir")


if __name__ == "__main__":
    unittest.main()
