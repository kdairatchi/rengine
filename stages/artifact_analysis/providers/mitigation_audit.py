"""ELF mitigation audit — pure-Python read of ELF headers to check PIE,
stack canary, NX, RELRO, FORTIFY, and debug symbols.

Nightmare-informed vulnerability class detection (`04-bof_variable`,
`51-aslrpie`, `61-nx`, `72-relro`). No rea/zword dependency for this
provider — standard-library-only — so it works as a baseline before
the full rea provider lands.

Each finding carries:
- `template_id` scoped to the fork's scanner namespace
- CWE ids from the operator's taxonomy
- severity from the operator's severity floor
- `matched_at` of the form `elf://<sha256>/<section>`
- `evidence` dict with the raw ELF fields that drove the decision
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from shared.definitions.artifacts import ArtifactKind
from shared.services.artifact_ingest.base import (
    ArtifactFinding,
    ArtifactProvider,
    IngestedBlob,
)

# ELF header constants (see `man elf`)
ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
ET_DYN = 3

# Dynamic tag constants
DT_NULL = 0
DT_NEEDED = 1
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DT_BIND_NOW = 24
DT_PLTREL = 20
DT_JMPREL = 23
DT_RELA = 7
DT_REL = 17

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

# Program header types
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

# Section header types
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOBITS = 8
SHT_DYNSYM = 11

# Program header flags
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4


@dataclass(frozen=True, slots=True)
class ElfMitigations:
    pie: bool
    stack_canary: bool
    nx: bool
    relro: str  # "none" | "partial" | "full"
    fortify_source: bool
    is_stripped: bool
    has_debug_info: bool
    bits: int  # 32 or 64
    reason: str = ""


def _read_header(data: bytes) -> tuple[int, int, int] | None:
    """Return (bits, endian_prefix, elf_type) or None if not ELF."""
    if len(data) < 52 or data[:4] != b"\x7fELF":
        return None
    elf_class = data[4]
    elf_data = data[5]
    if elf_class not in (ELFCLASS32, ELFCLASS64):
        return None
    bits = 32 if elf_class == ELFCLASS32 else 64
    endian = "<" if elf_data == ELFDATA2LSB else ">"
    (etype,) = struct.unpack(endian + "H", data[16:18])
    return bits, endian, etype


def parse_mitigations(blob_bytes: bytes) -> ElfMitigations | None:
    """Return the full mitigation set, or None for non-ELF input."""
    header = _read_header(blob_bytes)
    if header is None:
        return None
    bits, endian, etype = header

    # Program-header offsets differ per class
    if bits == 64:
        (phoff,) = struct.unpack(endian + "Q", blob_bytes[32:40])
        (phentsize,) = struct.unpack(endian + "H", blob_bytes[54:56])
        (phnum,) = struct.unpack(endian + "H", blob_bytes[56:58])
        (shoff,) = struct.unpack(endian + "Q", blob_bytes[40:48])
        (shentsize,) = struct.unpack(endian + "H", blob_bytes[58:60])
        (shnum,) = struct.unpack(endian + "H", blob_bytes[60:62])
        (shstrndx,) = struct.unpack(endian + "H", blob_bytes[62:64])
    else:
        (phoff,) = struct.unpack(endian + "I", blob_bytes[28:32])
        (phentsize,) = struct.unpack(endian + "H", blob_bytes[42:44])
        (phnum,) = struct.unpack(endian + "H", blob_bytes[44:46])
        (shoff,) = struct.unpack(endian + "I", blob_bytes[32:36])
        (shentsize,) = struct.unpack(endian + "H", blob_bytes[46:48])
        (shnum,) = struct.unpack(endian + "H", blob_bytes[48:50])
        (shstrndx,) = struct.unpack(endian + "H", blob_bytes[50:52])

    nx = True  # default — only false if PT_GNU_STACK is X-flagged
    has_gnu_relro = False
    for i in range(phnum):
        base = phoff + i * phentsize
        if base + phentsize > len(blob_bytes):
            break
        if bits == 64:
            (p_type,) = struct.unpack(endian + "I", blob_bytes[base : base + 4])
            (p_flags,) = struct.unpack(endian + "I", blob_bytes[base + 4 : base + 8])
        else:
            (p_type,) = struct.unpack(endian + "I", blob_bytes[base : base + 4])
            (p_flags,) = struct.unpack(
                endian + "I", blob_bytes[base + 24 : base + 28]
            )
        if p_type == PT_GNU_STACK:
            nx = not bool(p_flags & PF_X)
        elif p_type == PT_GNU_RELRO:
            has_gnu_relro = True

    # Section headers → symbols + DYNAMIC
    pie = etype == ET_DYN  # necessary, confirmed by DT_FLAGS_1 below
    stack_canary = False
    fortify_source = False
    has_debug_info = False
    is_stripped = True  # becomes False when we find SHT_SYMTAB
    bind_now = False

    symbol_names: list[bytes] = []
    section_names: list[bytes] = []
    shstrtab_data = b""

    # First pass: resolve shstrtab so we can label sections
    sh_entry_size = shentsize
    if shoff and shstrndx and shnum:
        base = shoff + shstrndx * sh_entry_size
        if base + sh_entry_size <= len(blob_bytes):
            if bits == 64:
                (sh_offset,) = struct.unpack(
                    endian + "Q", blob_bytes[base + 24 : base + 32]
                )
                (sh_size,) = struct.unpack(
                    endian + "Q", blob_bytes[base + 32 : base + 40]
                )
            else:
                (sh_offset,) = struct.unpack(
                    endian + "I", blob_bytes[base + 16 : base + 20]
                )
                (sh_size,) = struct.unpack(
                    endian + "I", blob_bytes[base + 20 : base + 24]
                )
            shstrtab_data = blob_bytes[sh_offset : sh_offset + sh_size]

    for i in range(shnum):
        base = shoff + i * sh_entry_size
        if base + sh_entry_size > len(blob_bytes):
            break
        (sh_name,) = struct.unpack(endian + "I", blob_bytes[base : base + 4])
        (sh_type,) = struct.unpack(endian + "I", blob_bytes[base + 4 : base + 8])
        if bits == 64:
            (sh_offset,) = struct.unpack(
                endian + "Q", blob_bytes[base + 24 : base + 32]
            )
            (sh_size,) = struct.unpack(
                endian + "Q", blob_bytes[base + 32 : base + 40]
            )
            (sh_link,) = struct.unpack(
                endian + "I", blob_bytes[base + 40 : base + 44]
            )
            (sh_entsize,) = struct.unpack(
                endian + "Q", blob_bytes[base + 56 : base + 64]
            )
        else:
            (sh_offset,) = struct.unpack(
                endian + "I", blob_bytes[base + 16 : base + 20]
            )
            (sh_size,) = struct.unpack(
                endian + "I", blob_bytes[base + 20 : base + 24]
            )
            (sh_link,) = struct.unpack(
                endian + "I", blob_bytes[base + 24 : base + 28]
            )
            (sh_entsize,) = struct.unpack(
                endian + "I", blob_bytes[base + 36 : base + 40]
            )
        section_name = b""
        if shstrtab_data and sh_name < len(shstrtab_data):
            end = shstrtab_data.find(b"\x00", sh_name)
            section_name = shstrtab_data[sh_name:end]
        section_names.append(section_name)

        if section_name.startswith(b".debug_"):
            has_debug_info = True
        if sh_type == SHT_SYMTAB:
            is_stripped = False

        if sh_type in (SHT_SYMTAB, SHT_DYNSYM):
            # resolve matching strtab via sh_link
            link_base = shoff + sh_link * sh_entry_size
            if link_base + sh_entry_size > len(blob_bytes):
                continue
            if bits == 64:
                (ln_off,) = struct.unpack(
                    endian + "Q", blob_bytes[link_base + 24 : link_base + 32]
                )
                (ln_sz,) = struct.unpack(
                    endian + "Q", blob_bytes[link_base + 32 : link_base + 40]
                )
            else:
                (ln_off,) = struct.unpack(
                    endian + "I", blob_bytes[link_base + 16 : link_base + 20]
                )
                (ln_sz,) = struct.unpack(
                    endian + "I", blob_bytes[link_base + 20 : link_base + 24]
                )
            strtab = blob_bytes[ln_off : ln_off + ln_sz]
            sym_entry = 24 if bits == 64 else 16
            if sh_entsize and sh_entsize != sym_entry:
                sym_entry = sh_entsize
            if sh_size and sym_entry > 0:
                count = sh_size // sym_entry
                for j in range(count):
                    off = sh_offset + j * sym_entry
                    if off + 4 > len(blob_bytes):
                        break
                    (nm_off,) = struct.unpack(
                        endian + "I", blob_bytes[off : off + 4]
                    )
                    if nm_off < len(strtab):
                        end = strtab.find(b"\x00", nm_off)
                        name = strtab[nm_off:end]
                        symbol_names.append(name)
                        if name == b"__stack_chk_fail":
                            stack_canary = True
                        elif name.startswith(b"__") and name.endswith(b"_chk"):
                            fortify_source = True

        if sh_type == 6:  # SHT_DYNAMIC
            dyn_entry = 16 if bits == 64 else 8
            if sh_size and sh_offset + sh_size <= len(blob_bytes):
                for j in range(sh_size // dyn_entry):
                    off = sh_offset + j * dyn_entry
                    if bits == 64:
                        (d_tag,) = struct.unpack(
                            endian + "Q", blob_bytes[off : off + 8]
                        )
                        (d_val,) = struct.unpack(
                            endian + "Q", blob_bytes[off + 8 : off + 16]
                        )
                    else:
                        (d_tag,) = struct.unpack(
                            endian + "i", blob_bytes[off : off + 4]
                        )
                        (d_val,) = struct.unpack(
                            endian + "I", blob_bytes[off + 4 : off + 8]
                        )
                    if d_tag == DT_NULL:
                        break
                    if d_tag == DT_FLAGS and d_val & DF_BIND_NOW:
                        bind_now = True
                    elif d_tag == DT_FLAGS_1:
                        if d_val & DF_1_NOW:
                            bind_now = True
                        if d_val & DF_1_PIE:
                            pie = True
                    elif d_tag == DT_BIND_NOW:
                        bind_now = True

    if has_gnu_relro and bind_now:
        relro = "full"
    elif has_gnu_relro:
        relro = "partial"
    else:
        relro = "none"

    return ElfMitigations(
        pie=pie,
        stack_canary=stack_canary,
        nx=nx,
        relro=relro,
        fortify_source=fortify_source,
        is_stripped=is_stripped,
        has_debug_info=has_debug_info,
        bits=bits,
        reason="parsed from ELF program + section headers",
    )


_TEMPLATE_NS = "fork.elf"

_FINDINGS: tuple[tuple[str, str, tuple[str, ...], str, callable], ...] = (
    (
        f"{_TEMPLATE_NS}.pie_disabled",
        "MEDIUM",
        ("CWE-1281",),
        "ASLR/PIE disabled — base address is predictable",
        lambda m: not m.pie,
    ),
    (
        f"{_TEMPLATE_NS}.stack_canary_disabled",
        "MEDIUM",
        ("CWE-121",),
        "Stack canary (SSP) disabled — stack-buffer overflows unguarded",
        lambda m: not m.stack_canary,
    ),
    (
        f"{_TEMPLATE_NS}.nx_disabled",
        "HIGH",
        ("CWE-119",),
        "NX / DEP disabled — code injection into writable pages executable",
        lambda m: not m.nx,
    ),
    (
        f"{_TEMPLATE_NS}.relro_none",
        "MEDIUM",
        ("CWE-1332",),
        "No RELRO — GOT entries writable, GOT-overwrite trivial",
        lambda m: m.relro == "none",
    ),
    (
        f"{_TEMPLATE_NS}.relro_partial",
        "LOW",
        ("CWE-1332",),
        "Only partial RELRO — PLT GOT entries still writable",
        lambda m: m.relro == "partial",
    ),
    (
        f"{_TEMPLATE_NS}.fortify_source_disabled",
        "LOW",
        ("CWE-120",),
        "`_FORTIFY_SOURCE` disabled — bounded-copy variants absent",
        lambda m: not m.fortify_source,
    ),
    (
        f"{_TEMPLATE_NS}.debug_symbols_in_release",
        "LOW",
        ("CWE-540",),
        "Debug symbols shipped in release binary — aids reverse engineering",
        lambda m: m.has_debug_info,
    ),
)


class ElfMitigationAuditProvider:
    """Audits every mitigation flag for an ELF binary."""

    capability_name: str = "fork.elf.mitigation_audit"

    def supports(self, kind: ArtifactKind) -> bool:
        return kind is ArtifactKind.ELF

    def run(self, blob: IngestedBlob, scan_ctx: object) -> list[ArtifactFinding]:
        try:
            raw = Path(blob.path).read_bytes()
        except OSError:
            return []
        mitigations = parse_mitigations(raw)
        if mitigations is None:
            return []
        matched_at = f"elf://{blob.sha256}/header"
        results: list[ArtifactFinding] = []
        evidence = {
            "pie": mitigations.pie,
            "stack_canary": mitigations.stack_canary,
            "nx": mitigations.nx,
            "relro": mitigations.relro,
            "fortify_source": mitigations.fortify_source,
            "is_stripped": mitigations.is_stripped,
            "has_debug_info": mitigations.has_debug_info,
            "bits": mitigations.bits,
        }
        for template_id, severity, cwes, description, predicate in _FINDINGS:
            if predicate(mitigations):
                results.append(
                    ArtifactFinding(
                        template_id=template_id,
                        severity=severity,
                        matched_at=matched_at,
                        cwe_ids=cwes,
                        description=description,
                        evidence=evidence,
                    )
                )
        return results
