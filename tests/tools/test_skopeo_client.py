"""Unit tests for tools.skopeo.client (lane 3)."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from tools.skopeo import client as skopeo


class RefValidation(unittest.TestCase):
    def test_accepts_tag(self):
        skopeo._assert_ref("docker://library/nginx:1.25")  # no raise

    def test_accepts_digest(self):
        skopeo._assert_ref(
            "docker://library/nginx@sha256:" + "a" * 64
        )  # no raise

    def test_accepts_scoped_registry(self):
        skopeo._assert_ref("docker://ghcr.io/owner/repo:v1.2.3")  # no raise

    def test_rejects_shell_metacharacters(self):
        with self.assertRaises(skopeo.SkopeoRefInvalid):
            skopeo._assert_ref("docker://library/nginx;rm -rf /")

    def test_rejects_whitespace(self):
        with self.assertRaises(skopeo.SkopeoRefInvalid):
            skopeo._assert_ref("docker://library/nginx :latest")

    def test_rejects_wrong_scheme(self):
        with self.assertRaises(skopeo.SkopeoRefInvalid):
            skopeo._assert_ref("http://library/nginx:1.25")

    def test_rejects_empty(self):
        with self.assertRaises(skopeo.SkopeoRefInvalid):
            skopeo._assert_ref("docker://")


class CopyToOci(unittest.TestCase):
    def _fake_run_factory(self, *, rc=0, writes_tar=True, stderr=b""):
        """Build a subprocess.run double that writes a tarball at the
        destination path (parsed from argv[-1]: `oci-archive:<path>`)."""

        def run(cmd, *args, **kwargs):
            if writes_tar:
                dest = cmd[-1]
                assert dest.startswith("oci-archive:")
                path = dest[len("oci-archive:"):]
                with open(path, "wb") as fp:
                    fp.write(b"OCI-TAR-STUB")
            m = MagicMock()
            m.returncode = rc
            m.stderr = stderr
            m.stdout = b""
            return m

        return run

    def test_happy_path(self):
        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run", side_effect=self._fake_run_factory()
        ):
            got = skopeo.copy_to_oci(
                "docker://library/nginx:1.25", max_bytes=1_000_000
            )
        self.assertEqual(got, b"OCI-TAR-STUB")

    def test_binary_missing_raises(self):
        with patch("shutil.which", return_value=None):
            with self.assertRaises(skopeo.SkopeoNotInstalled):
                skopeo.copy_to_oci(
                    "docker://library/nginx:1.25", max_bytes=1_000_000
                )

    def test_nonzero_exit_raises(self):
        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run",
            side_effect=self._fake_run_factory(
                rc=1, writes_tar=False, stderr=b"unable to pull"
            ),
        ):
            with self.assertRaises(skopeo.SkopeoError) as cm:
                skopeo.copy_to_oci(
                    "docker://library/nginx:1.25", max_bytes=1_000_000
                )
        self.assertIn("exited 1", str(cm.exception))

    def test_missing_tarball_raises(self):
        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run",
            side_effect=self._fake_run_factory(rc=0, writes_tar=False),
        ):
            with self.assertRaises(skopeo.SkopeoError) as cm:
                skopeo.copy_to_oci(
                    "docker://library/nginx:1.25", max_bytes=1_000_000
                )
        self.assertIn("no tarball", str(cm.exception))

    def test_timeout_raises(self):
        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["skopeo"], timeout=1),
        ):
            with self.assertRaises(skopeo.SkopeoError) as cm:
                skopeo.copy_to_oci(
                    "docker://library/nginx:1.25",
                    max_bytes=1_000_000,
                    timeout=1,
                )
        self.assertIn("timed out", str(cm.exception))

    def test_oversize_raises(self):
        # Fake run writes a 12-byte stub; cap at 5 bytes should trip.
        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run", side_effect=self._fake_run_factory()
        ):
            with self.assertRaises(skopeo.SkopeoError) as cm:
                skopeo.copy_to_oci(
                    "docker://library/nginx:1.25", max_bytes=5
                )
        self.assertIn("over max", str(cm.exception))

    def test_rejects_malformed_ref_before_subprocess(self):
        """Ref shape is checked before skopeo is invoked; subprocess.run
        must not be called when the ref is bad."""
        run_mock = MagicMock()
        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run", run_mock
        ):
            with self.assertRaises(skopeo.SkopeoRefInvalid):
                skopeo.copy_to_oci("not-a-docker-ref", max_bytes=1)
        run_mock.assert_not_called()

    def test_passes_shell_false_contract(self):
        """subprocess.run is called with a list and no shell=True."""
        captured = {}

        def fake_run(cmd, *args, **kwargs):
            captured["cmd"] = cmd
            captured["kwargs"] = kwargs
            dest = cmd[-1]
            with open(dest[len("oci-archive:"):], "wb") as fp:
                fp.write(b"x")
            m = MagicMock()
            m.returncode = 0
            m.stderr = b""
            return m

        with patch("shutil.which", return_value="/usr/bin/skopeo"), patch(
            "subprocess.run", side_effect=fake_run
        ):
            skopeo.copy_to_oci(
                "docker://library/nginx:1.25", max_bytes=100
            )
        self.assertIsInstance(captured["cmd"], list)
        self.assertEqual(captured["cmd"][0], "/usr/bin/skopeo")
        self.assertEqual(captured["cmd"][1], "copy")
        self.assertIn("docker://library/nginx:1.25", captured["cmd"])
        self.assertNotIn("shell", captured["kwargs"])


@unittest.skipUnless(
    shutil.which("skopeo"), "skopeo not installed on this host"
)
class LiveSkopeo(unittest.TestCase):
    """Hits a real skopeo. Smoke-test only; real pulls are too heavy."""

    def test_version_runs(self):
        proc = subprocess.run(
            [shutil.which("skopeo"), "--version"],
            capture_output=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(b"skopeo", proc.stdout)


if __name__ == "__main__":
    unittest.main()
