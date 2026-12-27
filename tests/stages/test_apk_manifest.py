"""Tests for ticket 13's APK provider."""

from __future__ import annotations

import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from tests.services._fixtures import bootstrap  # noqa: E402

bootstrap()

import importlib.util  # noqa: E402
import sys  # noqa: E402

_HERE = Path(__file__).resolve().parents[2]


def _load(fq: str, path: Path):
    if fq in sys.modules:
        return sys.modules[fq]
    import types

    parts = fq.split(".")
    for i in range(1, len(parts)):
        parent = ".".join(parts[:i])
        if parent not in sys.modules:
            pkg = types.ModuleType(parent)
            pkg.__path__ = [str(_HERE / Path(*parts[:i]))]
            sys.modules[parent] = pkg
    spec = importlib.util.spec_from_file_location(fq, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[fq] = mod
    spec.loader.exec_module(mod)
    return mod


apk = _load(
    "stages.artifact_analysis.providers.apk_manifest",
    _HERE / "stages/artifact_analysis/providers/apk_manifest.py",
)

ArtifactKind = sys.modules["shared.definitions.artifacts"].ArtifactKind
IngestedBlob = sys.modules["shared.services.artifact_ingest.base"].IngestedBlob


def _build_axml_with_flag(flag_name: str, value: bool) -> bytes:
    """Build a minimal AXML with a single string pool containing `flag_name`
    and one attribute block declaring (flag_name, TYPE_BOOLEAN, value).

    Enough to exercise `parse_android_manifest` + `_debug_flag_set`.
    """
    # Strings: ["android", flag_name]
    strings = ["android", flag_name]
    string_bytes = b""
    offsets = []
    for s in strings:
        offsets.append(len(string_bytes))
        encoded = s.encode("utf-16-le")
        string_bytes += struct.pack("<H", len(s)) + encoded + b"\x00\x00"
    # Round up string_bytes to 4
    while len(string_bytes) % 4:
        string_bytes += b"\x00"

    # String pool header: type(2) headerSize(2) size(4)
    # header: 28 bytes (type:4 + stringCount:4 + styleCount:4 + flags:4 + stringsStart:4 + stylesStart:4 + __padding)
    # Actually: type(2) headerSize(2) chunkSize(4) stringCount(4) styleCount(4) flags(4) stringsStart(4) stylesStart(4)
    # That's 2+2+4+4+4+4+4+4 = 28 bytes header.
    pool_header_size = 28
    offsets_table = b"".join(struct.pack("<I", o) for o in offsets)
    strings_start = pool_header_size + len(offsets_table)
    pool_size = pool_header_size + len(offsets_table) + len(string_bytes)

    pool_chunk = (
        struct.pack(
            "<HHIIIIII",
            0x0001,  # type RES_STRING_POOL_TYPE low word
            pool_header_size,
            pool_size,
            len(strings),  # stringCount
            0,  # styleCount
            0,  # flags (utf16)
            strings_start,
            0,  # stylesStart
        )
        + offsets_table
        + string_bytes
    )

    # Attribute block: NS(4) name(4) raw(4) typeSize(2) typeRes0(1) typeDataType(1) data(4) = 20 bytes
    attr_block = struct.pack(
        "<IIIHBBI",
        0xFFFFFFFF,  # ns
        1,  # name index → flag_name
        0xFFFFFFFF,  # raw
        8,  # typedSize
        0,  # res0
        0x12,  # TYPE_INT_BOOLEAN
        0xFFFFFFFF if value else 0x00000000,
    )

    # Root AXML header: type(2)=0x0003, headerSize(2)=0x0008, size(4)
    total = 8 + len(pool_chunk) + len(attr_block)
    root_header = struct.pack("<HHI", 0x0003, 0x0008, total)
    return root_header + pool_chunk + attr_block


def _build_apk(
    *,
    with_manifest: bytes | None = None,
    include_dex: bool = True,
    include_sig: bool = True,
) -> bytes:
    """Build a minimal APK (ZIP) in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        if with_manifest is not None:
            zf.writestr("AndroidManifest.xml", with_manifest)
        if include_dex:
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 100)
        if include_sig:
            zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
            zf.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\n")
            zf.writestr("META-INF/CERT.RSA", b"\x30\x82" + b"\x00" * 100)
        # Add at least one resource so the APK isn't empty
        zf.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 100)
    return buf.getvalue()


class ParseAndroidManifest(unittest.TestCase):
    def test_debuggable_true_detected(self) -> None:
        axml = _build_axml_with_flag("debuggable", True)
        flags = apk.parse_android_manifest(axml)
        self.assertIsNotNone(flags)
        self.assertTrue(flags.debuggable)

    def test_debuggable_false_not_detected(self) -> None:
        axml = _build_axml_with_flag("debuggable", False)
        flags = apk.parse_android_manifest(axml)
        self.assertIsNotNone(flags)
        self.assertFalse(flags.debuggable)

    def test_allow_backup_true_detected(self) -> None:
        axml = _build_axml_with_flag("allowBackup", True)
        flags = apk.parse_android_manifest(axml)
        self.assertTrue(flags.allow_backup)

    def test_uses_cleartext_traffic_true_detected(self) -> None:
        axml = _build_axml_with_flag("usesCleartextTraffic", True)
        flags = apk.parse_android_manifest(axml)
        self.assertTrue(flags.uses_cleartext_traffic)

    def test_non_axml_returns_none(self) -> None:
        self.assertIsNone(apk.parse_android_manifest(b"not axml"))
        self.assertIsNone(apk.parse_android_manifest(b""))


class ApkProviderFindings(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _blob(self, raw: bytes) -> object:
        p = self.media / "app.apk"
        p.write_bytes(raw)
        return IngestedBlob(path=p, sha256="d" * 64, origin="test", size=len(raw))

    def test_unsigned_apk_yields_unsigned_finding(self) -> None:
        apk_bytes = _build_apk(include_sig=False)
        findings = apk.ApkManifestProvider().run(self._blob(apk_bytes), None)
        ids = {f.template_id for f in findings}
        self.assertIn("fork.apk.unsigned", ids)

    def test_v1_only_signed_apk_flagged(self) -> None:
        apk_bytes = _build_apk(include_sig=True)
        findings = apk.ApkManifestProvider().run(self._blob(apk_bytes), None)
        ids = {f.template_id for f in findings}
        self.assertIn("fork.apk.v1_only_signing", ids)
        self.assertNotIn("fork.apk.unsigned", ids)

    def test_debuggable_manifest_yields_finding(self) -> None:
        axml = _build_axml_with_flag("debuggable", True)
        apk_bytes = _build_apk(with_manifest=axml, include_sig=True)
        findings = apk.ApkManifestProvider().run(self._blob(apk_bytes), None)
        ids = {f.template_id for f in findings}
        self.assertIn("fork.apk.debuggable", ids)

    def test_no_dex_yields_finding(self) -> None:
        apk_bytes = _build_apk(include_dex=False, include_sig=True)
        findings = apk.ApkManifestProvider().run(self._blob(apk_bytes), None)
        ids = {f.template_id for f in findings}
        self.assertIn("fork.apk.no_dex", ids)

    def test_provider_only_supports_apk(self) -> None:
        provider = apk.ApkManifestProvider()
        self.assertTrue(provider.supports(ArtifactKind.APK))
        for other in (
            ArtifactKind.ELF,
            ArtifactKind.PE,
            ArtifactKind.MACHO,
            ArtifactKind.UNKNOWN,
        ):
            self.assertFalse(provider.supports(other))

    def test_bad_zip_returns_empty_findings(self) -> None:
        findings = apk.ApkManifestProvider().run(self._blob(b"not a zip"), None)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
