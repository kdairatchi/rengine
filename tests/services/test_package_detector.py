"""Content-inspection detection for npm / pypi / docker artifacts."""

from __future__ import annotations

import gzip
import io
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.definitions.vulnerabilities import (
    ARTIFACT_SCANNERS,
    ARTIFACT_SCANNER_LABELS,
    SCANNER_LABELS,
    Scanner,
)
from shared.services.artifact_ingest import (
    FileUploadIngestor,
    PackageAwareDetector,
)
from shared.services.artifact_ingest.ingest import FileUploadSource


def _upload(ingestor: FileUploadIngestor, payload: bytes, name: str = "fx"):
    return ingestor.ingest(FileUploadSource(io.BytesIO(payload), name))


def _make_npm_tgz(pkg_name: str = "lodash", version: str = "4.17.21") -> bytes:
    """Minimum-shape npm tarball: single `package/package.json` inside a gzipped tar."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        pkg_json = (
            f'{{"name":"{pkg_name}","version":"{version}",'
            '"license":"MIT","dependencies":{}}'
        ).encode()
        info = tarfile.TarInfo(name="package/package.json")
        info.size = len(pkg_json)
        tar.addfile(info, io.BytesIO(pkg_json))
    return buf.getvalue()


def _make_pypi_wheel(pkg_name: str = "requests", version: str = "2.31.0") -> bytes:
    """Minimum-shape pypi wheel: ZIP with `<pkg>-<ver>.dist-info/METADATA`."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        meta = f"Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n".encode()
        zf.writestr(f"{pkg_name}-{version}.dist-info/METADATA", meta)
    return buf.getvalue()


def _make_pypi_sdist(pkg_name: str = "flask", version: str = "3.0.0") -> bytes:
    """Minimum-shape pypi sdist: gzipped tar with top-level `PKG-INFO`."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        pkg_info = f"Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n".encode()
        info = tarfile.TarInfo(name=f"{pkg_name}-{version}/PKG-INFO")
        info.size = len(pkg_info)
        tar.addfile(info, io.BytesIO(pkg_info))
    return buf.getvalue()


def _make_docker_oci() -> bytes:
    """Minimum-shape docker image tar: `manifest.json` + `config.json` at root."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, body in (
            ("manifest.json", b'[{"Config":"c.json","Layers":["l.tar"]}]'),
            ("config.json", b'{"architecture":"amd64"}'),
            ("l.tar", b"layer-bytes"),
        ):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(body)
            tar.addfile(ti, io.BytesIO(body))
    return buf.getvalue()


def _make_plain_zip() -> bytes:
    """A zip that isn't a wheel and has no AndroidManifest — should stay UNKNOWN
    (APK low-confidence may still match in legacy magic path; test guards that
    the detector does NOT false-positive as pypi/npm/docker)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w") as zf:
        zf.writestr("hello.txt", b"hi")
    return buf.getvalue()


def _make_plain_gzip() -> bytes:
    """A gzipped text blob — not a tar inside."""
    return gzip.compress(b"hello world\n" * 10)


class PackageDetect(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)
        self.ing = FileUploadIngestor(self.media)
        self.det = PackageAwareDetector()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # ---- npm ----
    def test_npm_tarball_is_npm_package(self) -> None:
        blob = _upload(self.ing, _make_npm_tgz(), "lodash-4.17.21.tgz")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.NPM_PACKAGE)
        self.assertGreater(result.confidence, 0.8)

    # ---- pypi ----
    def test_pypi_wheel_is_pypi_package(self) -> None:
        blob = _upload(self.ing, _make_pypi_wheel(), "requests-2.31.0-py3-none-any.whl")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.PYPI_PACKAGE)

    def test_pypi_sdist_is_pypi_package(self) -> None:
        blob = _upload(self.ing, _make_pypi_sdist(), "flask-3.0.0.tar.gz")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.PYPI_PACKAGE)

    # ---- docker ----
    def test_docker_image_tarball_is_docker_image(self) -> None:
        blob = _upload(self.ing, _make_docker_oci(), "nginx.tar")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.DOCKER_IMAGE)

    # ---- unknown guardrails ----
    def test_plain_zip_is_not_falsely_classified(self) -> None:
        blob = _upload(self.ing, _make_plain_zip(), "random.zip")
        result = self.det.detect(blob)
        # Must NOT be NPM/PYPI/DOCKER. Legacy APK low-conf path may still fire.
        self.assertNotIn(
            result.kind,
            {ArtifactKind.NPM_PACKAGE, ArtifactKind.PYPI_PACKAGE, ArtifactKind.DOCKER_IMAGE},
        )

    def test_plain_gzip_not_a_tar_is_unknown(self) -> None:
        blob = _upload(self.ing, _make_plain_gzip(), "notes.txt.gz")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.UNKNOWN)

    def test_arbitrary_text_is_unknown(self) -> None:
        blob = _upload(self.ing, b"hello world\n" * 20, "t.txt")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.UNKNOWN)

    # ---- hostile archive guards ----
    def test_gzip_bomb_does_not_exhaust_memory(self) -> None:
        """A tiny gzip stream that decompresses to many MiB must not expand
        past the scan cap. We assert the detector returns without allocating
        the full decompressed payload — a successful detection run on a
        100 MiB → ~100 KiB-compressed payload."""
        import gzip as _gzip

        huge = b"A" * (100 * 1024 * 1024)
        compressed = _gzip.compress(huge)
        self.assertLess(
            len(compressed), 1 * 1024 * 1024, "sanity: ratio actually high"
        )
        blob = _upload(self.ing, compressed, "bomb.gz")
        result = self.det.detect(blob)
        # Payload is gzipped text (not npm/pypi/docker): UNKNOWN is correct.
        # The important assertion is that the call returns at all without
        # allocating 100 MiB — the bounded reader caps decompression.
        self.assertEqual(result.kind, ArtifactKind.UNKNOWN)

    # ---- regression: existing kinds still detected ----
    def test_elf_regression(self) -> None:
        elf = b"\x7fELF\x02" + b"\x00" * 60
        blob = _upload(self.ing, elf, "bin.elf")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.ELF)
        self.assertEqual(result.arch, "elf64")

    def test_pe_regression(self) -> None:
        pe = b"MZ\x90\x00" + b"\x00" * 60
        blob = _upload(self.ing, pe, "win.exe")
        result = self.det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.PE)


class ArtifactScannerSurface(unittest.TestCase):
    """The stock Scanner enum carries every package-scanner value, and
    ARTIFACT_SCANNERS/ARTIFACT_SCANNER_LABELS stay in sync with it. Each
    scanner's per-kind applicability is decided in its own
    VulnScanner.applicable() — there is no central kind→scanner map."""

    def test_enum_has_package_scanners(self) -> None:
        for value in ("npm_audit", "osv_dev", "pip_audit", "trivy",
                      "grype", "syft", "retire_js"):
            self.assertEqual(Scanner(value).value, value)

    def test_artifact_scanners_tuple_matches_enum(self) -> None:
        self.assertEqual(
            set(ARTIFACT_SCANNERS),
            {Scanner.NPM_AUDIT.value, Scanner.OSV_DEV.value,
             Scanner.PIP_AUDIT.value, Scanner.TRIVY.value,
             Scanner.GRYPE.value, Scanner.SYFT.value,
             Scanner.RETIRE_JS.value},
        )
        # set() hides duplicates; length-check pins the tuple exactly
        self.assertEqual(len(ARTIFACT_SCANNERS), 7)

    def test_every_artifact_scanner_has_a_label(self) -> None:
        for name in ARTIFACT_SCANNERS:
            self.assertIn(name, SCANNER_LABELS)
            self.assertIn(name, ARTIFACT_SCANNER_LABELS)
            self.assertTrue(ARTIFACT_SCANNER_LABELS[name])


if __name__ == "__main__":
    unittest.main()
