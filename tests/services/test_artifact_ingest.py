"""End-to-end unit tests for 12a's three seams + content-addressed storage.

Runs standalone — no reNgine Docker stack required.
"""

from __future__ import annotations

import io
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind, IngestError
from shared.services.artifact_ingest import (
    FileUploadIngestor,
    LocalPathIngestor,
    MagicByteDetector,
    URLIngestor,
    blob_path,
)
from shared.services.artifact_ingest.base import IngestFailure
from shared.services.artifact_ingest.ingest import (
    FileUploadSource,
    LocalPathSource,
    URLSource,
    attach_symbols,
)


ELF64_HEADER = b"\x7fELF\x02" + b"\x00" * 60  # 65 bytes total
PE_HEADER = b"MZ\x90\x00" + b"\x00" * 60
MACHO64_HEADER = b"\xfe\xed\xfa\xcf" + b"\x00" * 60
APK_HEADER = b"PK\x03\x04" + b"\x00" * 60
ARBITRARY_TEXT = b"hello world\n" * 10


class Ingest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    # ---- FileUploadIngestor ----
    def test_file_upload_landed_at_content_addressed_path(self) -> None:
        upload = FileUploadSource(io.BytesIO(ELF64_HEADER), "test.elf")
        ing = FileUploadIngestor(self.media)
        blob = ing.ingest(upload)
        self.assertEqual(blob.size, len(ELF64_HEADER))
        self.assertEqual(blob.path, blob_path(self.media, blob.sha256))
        self.assertTrue(blob.path.exists())
        self.assertTrue(blob.path.is_file())
        self.assertEqual(blob.path.read_bytes(), ELF64_HEADER)

    def test_file_upload_is_immutable_after_placement(self) -> None:
        upload = FileUploadSource(io.BytesIO(ELF64_HEADER), "test.elf")
        ing = FileUploadIngestor(self.media)
        blob = ing.ingest(upload)
        mode = blob.path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o444)

    def test_file_upload_idempotent_on_identical_bytes(self) -> None:
        ing = FileUploadIngestor(self.media)
        a = ing.ingest(FileUploadSource(io.BytesIO(ELF64_HEADER), "a.elf"))
        b = ing.ingest(FileUploadSource(io.BytesIO(ELF64_HEADER), "b.elf"))
        self.assertEqual(a.sha256, b.sha256)
        self.assertEqual(a.path, b.path)
        # One blob exists on disk
        self.assertEqual(
            len(list((self.media / "binaries").rglob("blob"))),
            1,
        )

    def test_file_upload_oversize_raises(self) -> None:
        huge = io.BytesIO(b"X" * 1024)
        ing = FileUploadIngestor(self.media, max_bytes=512)
        with self.assertRaises(IngestFailure) as cm:
            ing.ingest(FileUploadSource(huge, "huge"))
        self.assertEqual(cm.exception.code, IngestError.OVERSIZE)
        # No partial blob left behind
        self.assertEqual(list((self.media / "binaries").rglob("blob")), [])

    # ---- LocalPathIngestor ----
    def test_local_path_round_trip(self) -> None:
        src = self.media / "src.bin"
        src.write_bytes(ELF64_HEADER)
        ing = LocalPathIngestor(self.media)
        blob = ing.ingest(LocalPathSource(src))
        self.assertTrue(blob.path.exists())
        self.assertEqual(blob.size, len(ELF64_HEADER))
        self.assertTrue(blob.origin.startswith("path:"))

    def test_local_path_missing_raises(self) -> None:
        ing = LocalPathIngestor(self.media)
        with self.assertRaises(IngestFailure) as cm:
            ing.ingest(LocalPathSource(Path("/nonexistent/path/to/binary")))
        self.assertEqual(cm.exception.code, IngestError.PATH_NOT_FOUND)

    def test_local_path_oversize_declined_before_read(self) -> None:
        src = self.media / "big.bin"
        src.write_bytes(b"X" * 2048)
        ing = LocalPathIngestor(self.media, max_bytes=1024)
        with self.assertRaises(IngestFailure) as cm:
            ing.ingest(LocalPathSource(src))
        self.assertEqual(cm.exception.code, IngestError.OVERSIZE)

    # ---- URLIngestor ----
    def test_url_round_trip_against_local_http_server(self) -> None:
        payload = ELF64_HEADER

        class H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *a, **kw) -> None:  # noqa: ARG002
                pass

        server = HTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            ing = URLIngestor(self.media)
            blob = ing.ingest(URLSource(f"http://127.0.0.1:{port}/payload"))
            self.assertEqual(blob.size, len(payload))
            self.assertTrue(blob.origin.startswith("url:"))
        finally:
            server.shutdown()
            server.server_close()

    def test_url_oversize_content_length_refused(self) -> None:
        class H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "999999999")  # huge declared
                self.end_headers()
                self.wfile.write(b"x")

            def log_message(self, *a, **kw) -> None:  # noqa: ARG002
                pass

        server = HTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            ing = URLIngestor(self.media, max_bytes=1024)
            with self.assertRaises(IngestFailure) as cm:
                ing.ingest(URLSource(f"http://127.0.0.1:{port}/payload"))
            self.assertEqual(cm.exception.code, IngestError.OVERSIZE)
        finally:
            server.shutdown()
            server.server_close()

    def test_url_non_200_refused(self) -> None:
        class H(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(404)
                self.end_headers()

            def log_message(self, *a, **kw) -> None:  # noqa: ARG002
                pass

        server = HTTPServer(("127.0.0.1", 0), H)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            ing = URLIngestor(self.media)
            with self.assertRaises(IngestFailure) as cm:
                ing.ingest(URLSource(f"http://127.0.0.1:{port}/missing"))
            self.assertEqual(cm.exception.code, IngestError.FETCH_FAILED)
        finally:
            server.shutdown()
            server.server_close()

    # ---- SubtypeDetector ----
    def test_detect_elf_pe_macho_apk_unknown(self) -> None:
        det = MagicByteDetector()
        cases = (
            (ELF64_HEADER, ArtifactKind.ELF, "elf64"),
            (PE_HEADER, ArtifactKind.PE, "pe"),
            (MACHO64_HEADER, ArtifactKind.MACHO, "macho64"),
            (APK_HEADER, ArtifactKind.APK, "apk"),
            (ARBITRARY_TEXT, ArtifactKind.UNKNOWN, ""),
        )
        ing = FileUploadIngestor(self.media)
        for payload, expected_kind, expected_arch in cases:
            blob = ing.ingest(FileUploadSource(io.BytesIO(payload), "fx"))
            result = det.detect(blob)
            self.assertEqual(result.kind, expected_kind, f"payload={payload[:4]!r}")
            self.assertEqual(result.arch, expected_arch)

    def test_detect_unknown_is_not_an_error(self) -> None:
        ing = FileUploadIngestor(self.media)
        blob = ing.ingest(FileUploadSource(io.BytesIO(ARBITRARY_TEXT), "t.txt"))
        result = MagicByteDetector().detect(blob)
        self.assertEqual(result.kind, ArtifactKind.UNKNOWN)
        self.assertEqual(result.confidence, 0.0)
        self.assertTrue(result.reasons)

    # ---- Symbol siblings ----
    def test_attach_symbols_places_file_under_blob_directory(self) -> None:
        ing = FileUploadIngestor(self.media)
        blob = ing.ingest(FileUploadSource(io.BytesIO(ELF64_HEADER), "main.elf"))
        pdb = self.media / "test.pdb"
        pdb.write_bytes(b"debug-info-here")
        dest = attach_symbols(self.media, blob.sha256, pdb, "test.pdb")
        self.assertTrue(dest.exists())
        self.assertEqual(
            dest,
            self.media / "binaries" / blob.sha256[:2] / blob.sha256 / "symbols" / "test.pdb",
        )

    # ---- End-to-end pipeline ----
    def test_end_to_end_pipeline(self) -> None:
        """Upload → content-addressed store → detect → reproducible path."""
        ing = FileUploadIngestor(self.media)
        det = MagicByteDetector()
        blob = ing.ingest(FileUploadSource(io.BytesIO(ELF64_HEADER), "canary-off.elf"))
        result = det.detect(blob)
        self.assertEqual(result.kind, ArtifactKind.ELF)
        self.assertEqual(result.arch, "elf64")
        # Second ingest of same bytes = same path
        blob2 = ing.ingest(FileUploadSource(io.BytesIO(ELF64_HEADER), "same-bytes.elf"))
        self.assertEqual(blob.sha256, blob2.sha256)
        self.assertEqual(blob.path, blob2.path)


if __name__ == "__main__":
    unittest.main()
