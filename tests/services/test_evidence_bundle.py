"""Unit tests for EvidenceBundleService.

Service-level test — no FastAPI, no DB. Exercises every validator the
route delegates to, plus the storage layout the service writes.

Route-layer tests (auth, cross-target 404, multipart parsing) live
under tests/api/ once the fork's existing api-test harness is wired
(see tests/README). For now the service tests cover:

  * HAR shape rejection    (operator's "malformed metadata" axis)
  * HAR + screenshot size caps (operator's "oversized" axis)
  * Image magic-byte enforcement
  * Metadata envelope type checks
  * Server-controlled storage names (no researcher filename echo)
  * Manifest written with sha256s and redaction notice
"""

from __future__ import annotations

import json
import tempfile
import unittest
import uuid
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from shared.services.evidence_bundle.service import (
    EvidenceBundleIngestError,
    EvidenceBundleService,
    MetadataIn,
    ScreenshotIn,
    validate_metadata_envelope,
)


# Stand-in for the SQLModel so the service's row-build path works
# without sqlmodel installed on the test host. Shape matches the
# SQLModel fields we assert on.
@dataclass
class _FakeEvidenceBundle:
    id: uuid.UUID
    target_id: uuid.UUID
    uploader_id: uuid.UUID
    account_label: str
    run_id: str | None
    note: str | None
    har_sha256: str
    har_bytes: int
    screenshot_count: int
    screenshot_total_bytes: int
    storage_dir: str


def _patch_bundle_ctor():
    return patch(
        "shared.services.evidence_bundle.service._EvidenceBundle",
        return_value=_FakeEvidenceBundle,
    )


# Minimal valid HAR 1.2.
_HAR_OK = json.dumps(
    {"log": {"version": "1.2", "entries": []}}
).encode()

_PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 128
_JPEG_BYTES = b"\xff\xd8\xff" + b"\x00" * 128


def _svc(root: Path) -> EvidenceBundleService:
    return EvidenceBundleService(media_root=root)


def _tmpdir() -> Path:
    return Path(tempfile.mkdtemp(prefix="evidence-test-"))


def _ingest(
    svc: EvidenceBundleService,
    *,
    har: bytes = _HAR_OK,
    shots: list[bytes] | None = None,
    meta: MetadataIn | None = None,
):
    with _patch_bundle_ctor():
        return svc.ingest(
            target_id=uuid.uuid4(),
            uploader_id=uuid.uuid4(),
            har=har,
            screenshots=[ScreenshotIn(data=b) for b in (shots or [])],
            metadata=meta or MetadataIn(),
        )


class HarValidation(unittest.TestCase):
    def test_empty_rejected(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), har=b"")
        self.assertEqual(cm.exception.code, "har.empty")

    def test_not_json(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), har=b"<not json>")
        self.assertEqual(cm.exception.code, "har.not_json")

    def test_array_root_rejected(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), har=b"[1, 2, 3]")
        self.assertEqual(cm.exception.code, "har.wrong_shape")

    def test_missing_log_entries(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), har=b'{"log": {}}')
        self.assertEqual(cm.exception.code, "har.wrong_shape")

    def test_oversize(self):
        from shared.definitions.evidence_bundle import MAX_HAR_BYTES

        big = b"{" + b"a" * (MAX_HAR_BYTES + 1) + b"}"
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), har=big)
        self.assertEqual(cm.exception.code, "har.oversize")


class ScreenshotValidation(unittest.TestCase):
    def test_png_accepted(self):
        res = _ingest(_svc(_tmpdir()), shots=[_PNG_BYTES])
        self.assertEqual(res.bundle.screenshot_count, 1)
        files = {p.name for p in res.storage_dir.iterdir()}
        self.assertIn("screenshot_0001.png", files)

    def test_jpeg_accepted(self):
        res = _ingest(_svc(_tmpdir()), shots=[_JPEG_BYTES])
        files = {p.name for p in res.storage_dir.iterdir()}
        self.assertIn("screenshot_0001.jpg", files)

    def test_bad_magic_rejected(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), shots=[b"GIF89a" + b"\x00" * 100])
        self.assertEqual(cm.exception.code, "screenshots.bad_magic")

    def test_empty_rejected(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), shots=[b""])
        self.assertEqual(cm.exception.code, "screenshots.empty")

    def test_count_cap(self):
        from shared.definitions.evidence_bundle import MAX_SCREENSHOTS

        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(
                _svc(_tmpdir()),
                shots=[_PNG_BYTES] * (MAX_SCREENSHOTS + 1),
            )
        self.assertEqual(cm.exception.code, "screenshots.too_many")

    def test_oversize(self):
        from shared.definitions.evidence_bundle import MAX_SCREENSHOT_BYTES

        big = _PNG_BYTES + b"\x00" * MAX_SCREENSHOT_BYTES
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), shots=[big])
        self.assertEqual(cm.exception.code, "screenshots.oversize")


class MetadataValidation(unittest.TestCase):
    def test_label_too_long(self):
        meta = MetadataIn(account_label="x" * 500)
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), meta=meta)
        self.assertEqual(cm.exception.code, "metadata.account_label_too_long")

    def test_run_id_too_long(self):
        meta = MetadataIn(run_id="r" * 200)
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            _ingest(_svc(_tmpdir()), meta=meta)
        self.assertEqual(cm.exception.code, "metadata.run_id_too_long")

    def test_envelope_not_json(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            validate_metadata_envelope(b"<xml/>")
        self.assertEqual(cm.exception.code, "metadata.not_json")

    def test_envelope_oversize(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            validate_metadata_envelope(b'{"x":"' + b"a" * (16 * 1024) + b'"}')
        self.assertEqual(cm.exception.code, "metadata.oversize")

    def test_envelope_wrong_shape(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            validate_metadata_envelope(b'["a", "b"]')
        self.assertEqual(cm.exception.code, "metadata.wrong_shape")

    def test_envelope_wrong_type(self):
        with self.assertRaises(EvidenceBundleIngestError) as cm:
            validate_metadata_envelope(b'{"account_label": 42}')
        self.assertEqual(
            cm.exception.code, "metadata.account_label_wrong_type"
        )

    def test_envelope_happy_path(self):
        got = validate_metadata_envelope(
            b'{"account_label": "staff", "run_id": "r1", "note": "n"}'
        )
        self.assertEqual(got.account_label, "staff")
        self.assertEqual(got.run_id, "r1")
        self.assertEqual(got.note, "n")

    def test_envelope_empty_is_defaults(self):
        got = validate_metadata_envelope(b"")
        self.assertEqual(got.account_label, "")
        self.assertIsNone(got.run_id)


class StorageContract(unittest.TestCase):
    def test_storage_dir_is_uuid_hex_not_researcher_input(self):
        """Server generates the storage dir name — researcher can't
        traverse or overwrite."""
        root = _tmpdir()
        res = _ingest(_svc(root), shots=[_PNG_BYTES])
        # The bundle id's hex is the directory name; researcher
        # provided nothing that could have influenced it.
        self.assertEqual(
            res.bundle.storage_dir, f"evidence/{res.bundle.id.hex}"
        )
        self.assertTrue(res.storage_dir.is_dir())

    def test_manifest_written_with_sha256s_and_notice(self):
        root = _tmpdir()
        res = _ingest(
            _svc(root),
            shots=[_PNG_BYTES, _JPEG_BYTES],
            meta=MetadataIn(account_label="A", run_id="run-1"),
        )
        manifest = json.loads((res.storage_dir / "manifest.json").read_text())
        self.assertEqual(manifest["account_label"], "A")
        self.assertEqual(manifest["run_id"], "run-1")
        self.assertEqual(len(manifest["screenshots"]), 2)
        self.assertEqual(len(manifest["har"]["sha256"]), 64)
        self.assertIn("redaction_notice", manifest)
        self.assertIn("session cookies", manifest["redaction_notice"])

    def test_screenshot_count_and_total_bytes_recorded(self):
        root = _tmpdir()
        res = _ingest(_svc(root), shots=[_PNG_BYTES, _JPEG_BYTES])
        self.assertEqual(res.bundle.screenshot_count, 2)
        self.assertEqual(
            res.bundle.screenshot_total_bytes,
            len(_PNG_BYTES) + len(_JPEG_BYTES),
        )

    def test_har_sha256_matches(self):
        import hashlib

        root = _tmpdir()
        res = _ingest(_svc(root))
        self.assertEqual(
            res.bundle.har_sha256, hashlib.sha256(_HAR_OK).hexdigest()
        )


class SecurityNotices(unittest.TestCase):
    def test_redaction_notice_mentions_auth_and_cookies(self):
        root = _tmpdir()
        res = _ingest(_svc(root))
        notice = res.redaction_notice.lower()
        self.assertIn("authorization", notice)
        self.assertIn("cookie", notice)


if __name__ == "__main__":
    unittest.main()
