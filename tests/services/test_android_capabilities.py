"""Unit tests for the Android capability probe (lane 9)."""

from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import patch

from shared.services.android_runtime.capabilities import (
    CapStatus,
    probe,
)
from shared.services.android_runtime.container import HostCheck


class Probe(unittest.TestCase):
    def test_all_unavailable_when_nothing_present(self):
        with patch(
            "shared.services.android_runtime.container.host_check",
            return_value=HostCheck(
                ok=False,
                missing=["no binder"],
                message="no binder on this host",
            ),
        ), patch(
            "shutil.which", return_value=None
        ), patch(
            "pathlib.Path.is_file", return_value=False
        ), patch(
            "shared.services.android_runtime.frida_server.ALLOW_DOWNLOAD",
            False,
        ):
            rep = probe()
        d = {c.name: c for c in rep.caps}
        self.assertEqual(d["host.binder"].status, CapStatus.UNAVAILABLE)
        self.assertEqual(d["docker.cli"].status, CapStatus.UNAVAILABLE)
        self.assertEqual(d["frida.client"].status, CapStatus.UNAVAILABLE)
        self.assertEqual(d["frida.server.binary"].status, CapStatus.UNAVAILABLE)
        self.assertEqual(d["mode.batch"].status, CapStatus.UNAVAILABLE)
        self.assertEqual(d["mode.live"].status, CapStatus.UNAVAILABLE)

    def test_batch_available_when_pieces_present(self):
        with patch(
            "shared.services.android_runtime.container.host_check",
            return_value=HostCheck(ok=True, signals=["/dev/binder"], message="ok"),
        ), patch(
            "shutil.which",
            side_effect=lambda bin: "/usr/bin/" + bin
            if bin in ("docker", "frida")
            else None,
        ), patch(
            "pathlib.Path.is_file", return_value=True
        ):
            rep = probe()
        self.assertTrue(rep.available("host.binder"))
        self.assertTrue(rep.available("docker.cli"))
        self.assertTrue(rep.available("frida.client"))
        self.assertTrue(rep.available("mode.batch"))
        self.assertTrue(rep.available("mode.live"))

    def test_report_as_dict_has_capabilities_key(self):
        rep = probe()
        d = rep.as_dict()
        self.assertIn("capabilities", d)
        self.assertTrue(
            all({"name", "status", "reason"} <= set(c) for c in d["capabilities"])
        )

    def test_by_name_lookup(self):
        rep = probe()
        self.assertIsNotNone(rep.by_name("mode.batch"))
        self.assertIsNone(rep.by_name("mode.quantum"))

    def test_download_opt_in_surfaces_in_reason(self):
        with patch(
            "shared.services.android_runtime.frida_server.ALLOW_DOWNLOAD",
            True,
        ):
            rep = probe()
        cap = rep.by_name("frida.server.download")
        self.assertIsNotNone(cap)
        self.assertEqual(cap.status, CapStatus.AVAILABLE)
        self.assertIn("ALLOW_DOWNLOAD", cap.reason)


if __name__ == "__main__":
    unittest.main()
