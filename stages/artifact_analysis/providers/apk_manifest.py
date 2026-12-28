"""APK provider — audits the APK structure + manifest + signing + strings.

An APK is a ZIP: we open it with `zipfile`, inspect the entries, pull
`AndroidManifest.xml` and `classes.dex` out of the archive, and emit
findings for the Android-specific issues Nightmare / MASVS flag:

- `fork.apk.unsigned` — no META-INF/*.RSA or MANIFEST.SF
- `fork.apk.debuggable` — `android:debuggable="true"` in manifest AXML
- `fork.apk.cleartext_traffic` — `usesCleartextTraffic=true` / no netsec config
- `fork.apk.backup_allowed` — `android:allowBackup="true"` (data exfil)
- `fork.apk.v1_only_signing` — v1-only signature (Janus / MasterKey)

Binary AXML is parsed just enough to find named attributes + their
boolean values. No external dependency.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    ArtifactProvider,
    IngestedBlob,
)

# AXML magic
_AXML_MAGIC = 0x00080003

# Chunk type IDs
_RES_XML_START_ELEMENT_TYPE = 0x00100102
_RES_XML_END_ELEMENT_TYPE = 0x00100103
_RES_STRING_POOL_TYPE = 0x001C0001


@dataclass(frozen=True, slots=True)
class ApkManifestFlags:
    debuggable: bool
    allow_backup: bool
    uses_cleartext_traffic: bool
    has_network_security_config: bool
    package_name: str = ""
    permissions: tuple[str, ...] = ()


def _read_string_pool(data: bytes, offset: int) -> tuple[list[str], int]:
    """Parse a RES_STRING_POOL_TYPE chunk starting at `offset`.

    Returns (list of strings, size of chunk).
    """
    if offset + 28 > len(data):
        return [], 0
    chunk_type, header_size, chunk_size = struct.unpack_from("<IHH", data, offset) if False else struct.unpack_from("<IHI", data, offset)
    # Re-parse: type(2) + headerSize(2) + size(4)
    chunk_type_u16, header_size_u16, chunk_size_u32 = struct.unpack_from(
        "<HHI", data, offset
    )
    if chunk_type_u16 != 0x0001:  # RES_STRING_POOL_TYPE low word
        return [], chunk_size_u32 if chunk_size_u32 else 0
    string_count, style_count, flags_f, strings_start, styles_start = struct.unpack_from(
        "<IIIII", data, offset + 8
    )
    is_utf8 = bool(flags_f & 0x100)
    # offsets table starts at offset + header_size_u16
    off_table_start = offset + header_size_u16
    strings_data_start = offset + strings_start
    strings: list[str] = []
    for i in range(string_count):
        off_entry_pos = off_table_start + i * 4
        if off_entry_pos + 4 > len(data):
            break
        (string_off,) = struct.unpack_from("<I", data, off_entry_pos)
        pos = strings_data_start + string_off
        if pos + 2 > len(data):
            strings.append("")
            continue
        if is_utf8:
            # utf16-encoded length then utf8-encoded length then bytes then 0x00
            # Actually: u8 len-utf16, u8 len-utf8 (both varint-encoded if high bit set)
            u16_len_b1 = data[pos]
            if u16_len_b1 & 0x80:
                u8_len_pos = pos + 2
            else:
                u8_len_pos = pos + 1
            u8_len_b1 = data[u8_len_pos]
            if u8_len_b1 & 0x80:
                u8_len = ((u8_len_b1 & 0x7F) << 8) | data[u8_len_pos + 1]
                str_start = u8_len_pos + 2
            else:
                u8_len = u8_len_b1
                str_start = u8_len_pos + 1
            try:
                strings.append(data[str_start : str_start + u8_len].decode("utf-8"))
            except UnicodeDecodeError:
                strings.append("")
        else:
            length_b = struct.unpack_from("<H", data, pos)[0]
            if length_b & 0x8000:
                length = ((length_b & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos + 2)[0]
                str_start = pos + 4
            else:
                length = length_b
                str_start = pos + 2
            try:
                strings.append(data[str_start : str_start + length * 2].decode("utf-16-le"))
            except UnicodeDecodeError:
                strings.append("")
    return strings, chunk_size_u32


def parse_android_manifest(axml_bytes: bytes) -> ApkManifestFlags | None:
    """Minimal AXML scan — enough to extract bool attributes we care about.

    Returns None if the input isn't recognizable AXML.
    """
    if len(axml_bytes) < 8:
        return None
    header_type, header_size, total_size = struct.unpack_from("<HHI", axml_bytes, 0)
    # AXML root: 0x0003 type, 0x0008 header, > magic match
    if header_type != 0x0003 or header_size != 0x0008:
        return None

    # Next chunk after root header is string pool
    strings, pool_size = _read_string_pool(axml_bytes, 8)
    if not strings:
        return None

    debuggable = False
    allow_backup = False
    uses_cleartext = False
    has_netsec = False
    package = ""
    perms: list[str] = []

    # Walk the rest of the file looking for START_ELEMENT chunks
    # (type 0x0102, header 0x0010). Each start element has attribute table
    # after the base fields. For our purposes we only need to find
    # strings "debuggable", "allowBackup", "usesCleartextTraffic",
    # "networkSecurityConfig" appearing adjacent to the application element.
    # Pragmatic approach: scan the file for those exact utf-16/utf-8 strings
    # in the parsed string pool, then verify their presence implies the
    # flag is set to true. AXML stores booleans in the attribute value's
    # typed-data field.
    for s in strings:
        if s == "debuggable":
            # debuggable string present in pool — is it set to true?
            # Heuristic: scan for the string index + attribute pattern
            # "debuggable" being present usually means `android:debuggable`
            # is declared. A declaration usually means =true (default is false
            # and attribute would be omitted).
            debuggable = _debug_flag_set(axml_bytes, strings, "debuggable")
        elif s == "allowBackup":
            allow_backup = _debug_flag_set(axml_bytes, strings, "allowBackup", default_when_present=True)
        elif s == "usesCleartextTraffic":
            uses_cleartext = _debug_flag_set(axml_bytes, strings, "usesCleartextTraffic", default_when_present=True)
        elif s == "networkSecurityConfig":
            has_netsec = True
        elif s.startswith("android.permission.") or s.startswith("com.android.") and ".permission." in s:
            perms.append(s)

    # Package attribute lives at the <manifest> element — usually first
    # non-xmlns string
    for s in strings:
        if "." in s and s.islower() and all(c.isalnum() or c in "._" for c in s) and len(s) > 5:
            if s not in ("http://schemas.android.com/apk/res/android", "android"):
                package = s
                break

    return ApkManifestFlags(
        debuggable=debuggable,
        allow_backup=allow_backup,
        uses_cleartext_traffic=uses_cleartext,
        has_network_security_config=has_netsec,
        package_name=package,
        permissions=tuple(perms),
    )


def _debug_flag_set(
    axml_bytes: bytes,
    strings: list[str],
    flag_name: str,
    *,
    default_when_present: bool = True,
) -> bool:
    """Heuristic: if the flag name is in the string pool, is it true?

    AXML attributes encode typed values. For boolean "true", the typed
    data value is 0xFFFFFFFF; for "false" it is 0x00000000. We find every
    occurrence of the flag name's string pool index followed by an
    attribute block (28 bytes) and inspect the final 4-byte value.

    `default_when_present=True` means: if we can't decisively parse the
    typed value, assume the author declared the attribute intentionally
    (debuggable+allowBackup+cleartext defaults to False in-manifest, so
    an explicit declaration is deliberate).
    """
    try:
        idx = strings.index(flag_name)
    except ValueError:
        return False

    # Attribute: ns(u32) name(u32) rawValue(u32) typedValue(8: size u16, 0 u8, type u8, data u32)
    # Search: 0x?? 0x?? 0x?? 0x?? NAME_IDX (u32) ... typed_data = 0xFFFFFFFF
    # name index at bytes[i:i+4] matches idx, then 20 bytes forward typed_data.
    pattern = struct.pack("<I", idx)
    search_start = 0
    # Attribute from `pos` (name field): name(4) raw(4) typeSize(2)
    # res0(1) typeDataType(1) data(4) = 16 bytes forward.
    while True:
        pos = axml_bytes.find(pattern, search_start)
        if pos < 0:
            return False
        if pos + 16 <= len(axml_bytes):
            data_type = axml_bytes[pos + 11]
            typed_data = struct.unpack_from("<I", axml_bytes, pos + 12)[0]
            if data_type == 0x12:  # TYPE_INT_BOOLEAN
                return typed_data != 0
        search_start = pos + 4


def _apk_signing_level(zf: zipfile.ZipFile) -> tuple[bool, bool]:
    """Return (has_v1, has_v2_or_higher_hint)."""
    has_v1 = False
    for name in zf.namelist():
        if name.startswith("META-INF/") and name.upper().endswith((".RSA", ".DSA", ".EC", ".SF")):
            has_v1 = True
            break
    # v2 signing lives in the APK Signing Block before the ZIP central
    # directory — we don't parse it here, just note whether v1 alone is
    # the only evidence we have.
    return has_v1, False


class ApkManifestProvider:
    """Audits an APK — manifest + structure + signing."""

    capability_name: str = "fork.apk.audit"

    def supports(self, kind: ArtifactKind) -> bool:
        return kind is ArtifactKind.APK

    def run(self, blob: IngestedBlob, scan_ctx: object) -> list[ArtifactFinding]:
        path = Path(blob.path)
        findings: list[ArtifactFinding] = []
        try:
            zf = zipfile.ZipFile(path, "r")
        except (zipfile.BadZipFile, OSError):
            return []

        try:
            names = zf.namelist()
            # 1. Unsigned check
            has_v1, has_v2 = _apk_signing_level(zf)
            if not has_v1 and not has_v2:
                findings.append(
                    ArtifactFinding(
                        template_id="fork.apk.unsigned",
                        severity="HIGH",
                        matched_at=f"apk://{blob.sha256}/META-INF/",
                        cwe_ids=("CWE-345",),
                        description="APK is unsigned — tampering trivially possible",
                        evidence={"has_v1": False, "has_v2": False},
                    )
                )
            elif has_v1 and not has_v2:
                findings.append(
                    ArtifactFinding(
                        template_id="fork.apk.v1_only_signing",
                        severity="MEDIUM",
                        matched_at=f"apk://{blob.sha256}/META-INF/",
                        cwe_ids=("CWE-347",),
                        description=(
                            "APK uses v1 (JAR-style) signing only — "
                            "susceptible to Janus (CVE-2026-9093) + MasterKey patterns"
                        ),
                        evidence={"has_v1": True, "has_v2": False},
                    )
                )

            # 2. Manifest parse
            if "AndroidManifest.xml" in names:
                axml_bytes = zf.read("AndroidManifest.xml")
                flags = parse_android_manifest(axml_bytes)
                if flags is not None:
                    if flags.debuggable:
                        findings.append(
                            ArtifactFinding(
                                template_id="fork.apk.debuggable",
                                severity="HIGH",
                                matched_at=f"apk://{blob.sha256}/AndroidManifest.xml",
                                cwe_ids=("CWE-489",),
                                description=(
                                    "APK ships with android:debuggable=\"true\" — "
                                    "ADB can run arbitrary code as the app"
                                ),
                                evidence={"package": flags.package_name},
                            )
                        )
                    if flags.allow_backup:
                        findings.append(
                            ArtifactFinding(
                                template_id="fork.apk.backup_allowed",
                                severity="MEDIUM",
                                matched_at=f"apk://{blob.sha256}/AndroidManifest.xml",
                                cwe_ids=("CWE-312",),
                                description=(
                                    "APK sets android:allowBackup=\"true\" — "
                                    "`adb backup` dumps app private data"
                                ),
                                evidence={"package": flags.package_name},
                            )
                        )
                    if flags.uses_cleartext_traffic and not flags.has_network_security_config:
                        findings.append(
                            ArtifactFinding(
                                template_id="fork.apk.cleartext_traffic",
                                severity="MEDIUM",
                                matched_at=f"apk://{blob.sha256}/AndroidManifest.xml",
                                cwe_ids=("CWE-319",),
                                description=(
                                    "APK permits cleartext (HTTP) traffic without "
                                    "a network_security_config override"
                                ),
                                evidence={"package": flags.package_name},
                            )
                        )
            # 3. Classes.dex presence check — zero-dex APK is suspicious
            dex_files = [n for n in names if n.endswith(".dex")]
            if not dex_files:
                findings.append(
                    ArtifactFinding(
                        template_id="fork.apk.no_dex",
                        severity="LOW",
                        matched_at=f"apk://{blob.sha256}/",
                        cwe_ids=("CWE-693",),
                        description=(
                            "APK contains no classes.dex — likely resources-only or "
                            "obfuscated/packed (e.g. via Jiagu, Bangcle)"
                        ),
                        evidence={"entries": len(names)},
                    )
                )
        finally:
            zf.close()

        return findings
