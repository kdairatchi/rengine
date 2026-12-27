"""Magic-byte `SubtypeDetector` — the 12a-era stub.

Ticket 12 ships the rea-backed detector; this one is good enough to let
the end-to-end pipeline work before rea is wired. UNKNOWN is a valid result.
"""

from __future__ import annotations

from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import IngestedBlob, SubtypeResult

# (prefix, kind, arch, reason) tuples; first match wins.
_SIGNATURES: tuple[tuple[bytes, ArtifactKind, str, str], ...] = (
    (b"\x7fELF\x02", ArtifactKind.ELF, "elf64", "ELF 64-bit magic"),
    (b"\x7fELF\x01", ArtifactKind.ELF, "elf32", "ELF 32-bit magic"),
    (b"MZ", ArtifactKind.PE, "pe", "DOS/PE magic"),
    (b"\xfe\xed\xfa\xce", ArtifactKind.MACHO, "macho32", "Mach-O 32-bit magic"),
    (b"\xfe\xed\xfa\xcf", ArtifactKind.MACHO, "macho64", "Mach-O 64-bit magic"),
    (b"\xce\xfa\xed\xfe", ArtifactKind.MACHO, "macho32-be", "Mach-O 32-bit BE magic"),
    (b"\xcf\xfa\xed\xfe", ArtifactKind.MACHO, "macho64-be", "Mach-O 64-bit BE magic"),
    (b"\xca\xfe\xba\xbe", ArtifactKind.MACHO_UNIVERSAL, "fat", "Mach-O universal fat magic"),
    (b"dyld", ArtifactKind.DYLD_CACHE, "dyld", "dyld shared cache magic"),
    (b"PK\x03\x04", ArtifactKind.APK, "apk", "ZIP magic (APK is a ZIP)"),
)


class MagicByteDetector:
    """Reads the first 16 bytes, matches the first signature that fits."""

    HEADER_BYTES = 16

    capability_name: str = "magic_byte_detect"

    def detect(self, blob: IngestedBlob) -> SubtypeResult:
        with Path(blob.path).open("rb") as f:
            header = f.read(self.HEADER_BYTES)
        for prefix, kind, arch, reason in _SIGNATURES:
            if header.startswith(prefix):
                # APK is strictly ZIP+AndroidManifest; without that check we
                # may misclassify plain ZIPs. Flag APK as low-confidence here;
                # the rea-backed detector in ticket 12 upgrades it.
                confidence = 0.6 if kind is ArtifactKind.APK else 0.95
                return SubtypeResult(
                    kind=kind,
                    arch=arch,
                    confidence=confidence,
                    reasons=(reason,),
                )
        return SubtypeResult(
            kind=ArtifactKind.UNKNOWN,
            arch="",
            confidence=0.0,
            reasons=(f"no known magic in first {self.HEADER_BYTES} bytes",),
        )
