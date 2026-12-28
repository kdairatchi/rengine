"""Tests for ticket 12's artifact_analysis stage + Nightmare-informed providers."""

from __future__ import annotations

import io
import struct
import tempfile
import unittest
from pathlib import Path

from tests.services._fixtures import (  # noqa: E402 — bootstraps stubs
    bootstrap,
)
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


mit = _load(
    "stages.artifact_analysis.providers.mitigation_audit",
    _HERE / "stages/artifact_analysis/providers/mitigation_audit.py",
)
sec = _load(
    "stages.artifact_analysis.providers.strings_secrets",
    _HERE / "stages/artifact_analysis/providers/strings_secrets.py",
)
stage_mod = _load(
    "stages.artifact_analysis.stage",
    _HERE / "stages/artifact_analysis/stage.py",
)

ArtifactKind = sys.modules["shared.definitions.artifacts"].ArtifactKind
IngestedBlob = sys.modules["shared.services.artifact_ingest.base"].IngestedBlob


def _build_elf64(
    *,
    is_pie: bool = True,
    has_canary: bool = False,
    nx: bool = True,
    relro: str = "none",
    has_debug_info: bool = False,
    stripped: bool = True,
) -> bytes:
    """Build a minimal ELF64 that `parse_mitigations` can parse.

    Not a runnable binary — just enough header + section table to
    exercise the parser.
    """
    endian = "<"
    e_ident = bytes([0x7F, 0x45, 0x4C, 0x46, 2, 1, 1, 0]) + bytes(8)
    e_type = 3 if is_pie else 2  # ET_DYN vs ET_EXEC
    e_machine = 0x3E  # x86_64
    e_version = 1
    e_entry = 0
    e_flags = 0
    e_ehsize = 64
    e_phentsize = 56
    e_shentsize = 64

    # Program headers: optionally PT_GNU_STACK + PT_GNU_RELRO
    phdrs = []
    if not nx:
        # PT_GNU_STACK with X flag → nx off
        phdrs.append((0x6474E551, 0x1 | 0x4, 0, 0, 0, 0, 0, 0))
    else:
        # PT_GNU_STACK without X → nx on
        phdrs.append((0x6474E551, 0x2 | 0x4, 0, 0, 0, 0, 0, 0))

    if relro != "none":
        phdrs.append((0x6474E552, 0x4, 0, 0, 0, 0, 0, 0))

    e_phnum = len(phdrs)
    # Lay out: ehdr | phdrs | sections data | shdrs
    ehdr_size = 64
    phdrs_size = e_phentsize * e_phnum

    # Build section data:
    # [0] NULL
    # [1] shstrtab
    # [2] .dynamic (optional, with DT_FLAGS_1=DF_1_NOW if full RELRO)
    # [3] .symtab (if not stripped)
    # [4] .strtab (if not stripped)
    # [5] .debug_info (if has_debug_info)

    shstr = b"\x00.shstrtab\x00.dynamic\x00.symtab\x00.strtab\x00.debug_info\x00"
    # offsets into shstr:
    off_shstrtab = shstr.index(b".shstrtab")
    off_dynamic = shstr.index(b".dynamic")
    off_symtab = shstr.index(b".symtab")
    off_strtab = shstr.index(b".strtab")
    off_debug = shstr.index(b".debug_info")

    sections = [
        # (sh_name, sh_type, sh_flags, sh_addr, sh_offset_placeholder,
        #  sh_size_placeholder, sh_link, sh_info, sh_addralign, sh_entsize)
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),  # NULL
        (off_shstrtab, 3, 0, 0, 0, 0, 0, 0, 1, 0),  # SHT_STRTAB (shstrtab)
    ]

    if relro == "full":
        # DT_FLAGS_1=DF_1_NOW to flip bind_now
        dynamic_bytes = struct.pack(endian + "QQ", 0x6FFFFFFB, 0x1) + struct.pack(
            endian + "QQ", 0, 0
        )
        sections.append((off_dynamic, 6, 0, 0, 0, 0, 0, 0, 8, 16))
    else:
        dynamic_bytes = b""

    if not stripped:
        # SHT_SYMTAB with one symbol (optionally __stack_chk_fail)
        strtab_bytes = b"\x00__stack_chk_fail\x00other\x00"
        sym_entries: list[tuple[int, int, int, int, int, int]] = []
        # Sym64: st_name(4) st_info(1) st_other(1) st_shndx(2) st_value(8) st_size(8) = 24
        if has_canary:
            sym_entries.append((strtab_bytes.index(b"__stack_chk_fail"), 0, 0, 0, 0, 0))
        else:
            sym_entries.append((strtab_bytes.index(b"other"), 0, 0, 0, 0, 0))
        symtab_bytes = b""
        for sn, info, other, shndx, val, size in sym_entries:
            symtab_bytes += struct.pack(
                endian + "IBBHQQ", sn, info, other, shndx, val, size
            )
        # shlink=next section index (strtab)
        sections.append((off_symtab, 2, 0, 0, 0, 0, 0, 0, 8, 24))
        sections.append((off_strtab, 3, 0, 0, 0, 0, 0, 0, 1, 0))
    else:
        strtab_bytes = b""
        symtab_bytes = b""

    if has_debug_info:
        sections.append((off_debug, 1, 0, 0, 0, 0, 0, 0, 1, 0))
        debug_bytes = b"debug payload"
    else:
        debug_bytes = b""

    # Total section headers
    e_shnum = len(sections)
    shdrs_size = e_shentsize * e_shnum

    # Offsets: ehdr | phdrs | section data (concat) | shdrs
    data_offset = ehdr_size + phdrs_size
    # Concatenate section data in order; keep track of each section's
    # (offset, size).
    section_payload = b""

    # shstrtab lives first
    off_shstrtab_data = data_offset + len(section_payload)
    section_payload += shstr
    shstr_data_size = len(shstr)

    # dynamic
    off_dynamic_data = data_offset + len(section_payload) if dynamic_bytes else 0
    section_payload += dynamic_bytes
    dynamic_size = len(dynamic_bytes)

    # symtab
    off_symtab_data = data_offset + len(section_payload) if symtab_bytes else 0
    section_payload += symtab_bytes
    symtab_size = len(symtab_bytes)

    # strtab
    off_strtab_data = data_offset + len(section_payload) if strtab_bytes else 0
    section_payload += strtab_bytes
    strtab_size = len(strtab_bytes)

    # debug_info
    off_debug_data = data_offset + len(section_payload) if debug_bytes else 0
    section_payload += debug_bytes
    debug_size = len(debug_bytes)

    # shdrs follow section payload
    e_shoff = ehdr_size + phdrs_size + len(section_payload)
    e_shstrndx = 1  # .shstrtab is section index 1

    # Build ehdr
    ehdr = e_ident + struct.pack(
        endian + "HHIQQQIHHHHHH",
        e_type,
        e_machine,
        e_version,
        e_entry,
        ehdr_size + 0,  # e_phoff
        e_shoff,
        e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    )

    # Program headers (ELF64)
    phdrs_bytes = b""
    for p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align in phdrs:
        phdrs_bytes += struct.pack(
            endian + "IIQQQQQQ",
            p_type,
            p_flags,
            p_offset,
            p_vaddr,
            p_paddr,
            p_filesz,
            p_memsz,
            p_align,
        )

    # Section headers (ELF64)
    shdrs_bytes = b""

    # Map section index → (sh_name, sh_type, sh_offset, sh_size, sh_link, sh_entsize)
    # We'll build in the same order as `sections` and substitute offsets.
    final_sections: list[tuple] = []
    for idx, (sh_name, sh_type, sh_flags, sh_addr, _off_placeholder, _sz_placeholder, sh_link, sh_info, sh_addralign, sh_entsize) in enumerate(sections):
        if idx == 0:
            # NULL
            o, s, l = 0, 0, 0
        elif sh_name == off_shstrtab:
            o, s, l = off_shstrtab_data, shstr_data_size, 0
        elif sh_name == off_dynamic:
            o, s, l = off_dynamic_data, dynamic_size, 0
        elif sh_name == off_symtab:
            # link to next section (strtab) — SHT_STRTAB will be the section after this
            # We know strtab's index is idx+1 if we're laying them in-order.
            o, s = off_symtab_data, symtab_size
            l = idx + 1  # link to .strtab which follows
        elif sh_name == off_strtab:
            o, s, l = off_strtab_data, strtab_size, 0
        elif sh_name == off_debug:
            o, s, l = off_debug_data, debug_size, 0
        else:
            o, s, l = 0, 0, 0
        final_sections.append(
            (sh_name, sh_type, sh_flags, sh_addr, o, s, l, sh_info, sh_addralign, sh_entsize)
        )

    for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize in final_sections:
        shdrs_bytes += struct.pack(
            endian + "IIQQQQIIQQ",
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        )

    return ehdr + phdrs_bytes + section_payload + shdrs_bytes


class ElfMitigationParsing(unittest.TestCase):
    def test_canary_off_pie_on_nx_on_no_relro_from_header(self) -> None:
        elf = _build_elf64(
            is_pie=True, has_canary=False, nx=True, relro="none", stripped=True
        )
        result = mit.parse_mitigations(elf)
        self.assertIsNotNone(result)
        self.assertTrue(result.pie)
        self.assertFalse(result.stack_canary)
        self.assertTrue(result.nx)
        self.assertEqual(result.relro, "none")
        self.assertTrue(result.is_stripped)

    def test_canary_on_when_stack_chk_fail_in_symtab(self) -> None:
        elf = _build_elf64(
            is_pie=True, has_canary=True, nx=True, relro="none", stripped=False
        )
        result = mit.parse_mitigations(elf)
        self.assertIsNotNone(result)
        self.assertTrue(result.stack_canary)
        self.assertFalse(result.is_stripped)

    def test_nx_off_when_pt_gnu_stack_is_executable(self) -> None:
        elf = _build_elf64(nx=False)
        result = mit.parse_mitigations(elf)
        self.assertFalse(result.nx)

    def test_full_relro_when_gnu_relro_and_bindnow(self) -> None:
        elf = _build_elf64(relro="full")
        result = mit.parse_mitigations(elf)
        self.assertEqual(result.relro, "full")

    def test_partial_relro_when_gnu_relro_without_bindnow(self) -> None:
        elf = _build_elf64(relro="partial")
        result = mit.parse_mitigations(elf)
        self.assertEqual(result.relro, "partial")

    def test_debug_info_detected_when_debug_section_present(self) -> None:
        elf = _build_elf64(has_debug_info=True, stripped=False)
        result = mit.parse_mitigations(elf)
        self.assertTrue(result.has_debug_info)

    def test_non_elf_returns_none(self) -> None:
        self.assertIsNone(mit.parse_mitigations(b"not elf"))
        self.assertIsNone(mit.parse_mitigations(b""))


class ElfMitigationAuditProvider(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _blob(self, raw: bytes, kind=ArtifactKind.ELF) -> object:
        path = self.media / "blob"
        path.write_bytes(raw)
        return IngestedBlob(
            path=path, sha256="a" * 64, origin="test", size=len(raw)
        )

    def test_stripped_elf_emits_expected_findings(self) -> None:
        elf = _build_elf64(
            is_pie=True,
            has_canary=False,
            nx=True,
            relro="none",
            stripped=True,
        )
        provider = mit.ElfMitigationAuditProvider()
        findings = provider.run(self._blob(elf), None)
        ids = {f.template_id for f in findings}
        # pie on → no pie_disabled finding
        self.assertNotIn("fork.elf.pie_disabled", ids)
        self.assertIn("fork.elf.stack_canary_disabled", ids)
        self.assertIn("fork.elf.relro_none", ids)
        # no debug info → no debug finding
        self.assertNotIn("fork.elf.debug_symbols_in_release", ids)

    def test_canary_on_elf_does_not_emit_canary_finding(self) -> None:
        elf = _build_elf64(
            is_pie=True, has_canary=True, nx=True, relro="full", stripped=False
        )
        provider = mit.ElfMitigationAuditProvider()
        findings = provider.run(self._blob(elf), None)
        ids = {f.template_id for f in findings}
        self.assertNotIn("fork.elf.stack_canary_disabled", ids)
        self.assertNotIn("fork.elf.relro_none", ids)

    def test_provider_only_supports_elf(self) -> None:
        provider = mit.ElfMitigationAuditProvider()
        self.assertTrue(provider.supports(ArtifactKind.ELF))
        for other in (
            ArtifactKind.PE,
            ArtifactKind.MACHO,
            ArtifactKind.APK,
            ArtifactKind.UNKNOWN,
        ):
            self.assertFalse(provider.supports(other))


class StringsSecrets(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _blob(self, raw: bytes) -> object:
        p = self.media / "b"
        p.write_bytes(raw)
        return IngestedBlob(path=p, sha256="b" * 64, origin="test", size=len(raw))

    def test_extracts_runs_at_or_above_min_length(self) -> None:
        runs = sec.extract_strings(b"\x00abcdeF\x00gh\x00\x00World!!!\x00")
        self.assertIn("abcdeF", runs)
        self.assertIn("World!!!", runs)
        self.assertNotIn("gh", runs)  # too short

    def test_aws_access_key_detected(self) -> None:
        provider = sec.StringsSecretsProvider()
        findings = provider.run(
            self._blob(b"junk\x00AKIAIOSFODNN7EXAMPLE\x00more"), None
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].template_id, "fork.secrets.aws_access_key_id")
        self.assertIn("[REDACTED]", findings[0].evidence["redacted_sample"])

    def test_github_token_detected(self) -> None:
        provider = sec.StringsSecretsProvider()
        token = "ghp_" + "A" * 36
        findings = provider.run(self._blob(b"\x00" + token.encode()), None)
        ids = {f.template_id for f in findings}
        self.assertIn("fork.secrets.github_personal_token", ids)

    def test_private_key_detected_critical(self) -> None:
        provider = sec.StringsSecretsProvider()
        key = b"-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
        findings = provider.run(self._blob(b"\x00" + key), None)
        self.assertTrue(any(f.severity == "CRITICAL" for f in findings))

    def test_no_secrets_no_findings(self) -> None:
        provider = sec.StringsSecretsProvider()
        findings = provider.run(self._blob(b"just some harmless text here"), None)
        self.assertEqual(findings, [])

    def test_provider_supports_every_kind(self) -> None:
        provider = sec.StringsSecretsProvider()
        for kind in ArtifactKind:
            self.assertTrue(provider.supports(kind))


class StageDispatch(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _blob(self, raw: bytes) -> object:
        p = self.media / "b"
        p.write_bytes(raw)
        return IngestedBlob(path=p, sha256="c" * 64, origin="test", size=len(raw))

    def test_analyze_blob_runs_supporting_providers(self) -> None:
        elf = _build_elf64(is_pie=False, nx=False, stripped=True)
        aws_in_blob = elf + b"\x00AKIAABCDEFGHIJKLMNOP\x00"
        blob = self._blob(aws_in_blob)
        providers = [
            mit.ElfMitigationAuditProvider(),
            sec.StringsSecretsProvider(),
        ]
        result = stage_mod.analyze_blob(blob, ArtifactKind.ELF, providers)
        ids = {f.template_id for f in result.findings}
        self.assertIn("fork.elf.pie_disabled", ids)
        self.assertIn("fork.elf.nx_disabled", ids)
        self.assertIn("fork.secrets.aws_access_key_id", ids)
        self.assertFalse(result.any_provider_errored)

    def test_provider_exception_is_captured_per_run(self) -> None:
        class ExplodingProvider:
            capability_name = "explodes"

            def supports(self, kind):
                return True

            def run(self, blob, ctx):
                raise RuntimeError("boom")

        blob = self._blob(b"some bytes")
        result = stage_mod.analyze_blob(
            blob, ArtifactKind.UNKNOWN, [ExplodingProvider()]
        )
        self.assertTrue(result.any_provider_errored)
        self.assertEqual(len(result.runs), 1)
        self.assertIn("RuntimeError", result.runs[0].error)

    def test_provider_that_does_not_support_kind_is_skipped(self) -> None:
        blob = self._blob(b"xxx")
        result = stage_mod.analyze_blob(
            blob, ArtifactKind.APK, [mit.ElfMitigationAuditProvider()]
        )
        self.assertEqual(result.runs, ())


class SourceAutoDetectionWiring(unittest.TestCase):
    """Ticket 33 wiring: analyze_blob populates `detected_sources`."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.media = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _blob(self, raw: bytes) -> object:
        p = self.media / "b"
        p.write_bytes(raw)
        return IngestedBlob(path=p, sha256="e" * 64, origin="test", size=len(raw))

    def test_github_url_in_elf_strings_becomes_detected_source(self) -> None:
        elf = _build_elf64(is_pie=True, nx=True, stripped=True)
        elf_plus_marker = elf + b"\x00github.com/anthropics/claude-code\x00"
        result = stage_mod.analyze_blob(
            self._blob(elf_plus_marker),
            ArtifactKind.ELF,
            [mit.ElfMitigationAuditProvider()],
        )
        self.assertEqual(len(result.detected_sources), 1)
        self.assertEqual(
            result.detected_sources[0].url,
            "https://github.com/anthropics/claude-code",
        )

    def test_apk_extras_package_name_yields_store_urls(self) -> None:
        apk_header = b"PK\x03\x04" + b"\x00" * 100
        provider = sec.StringsSecretsProvider()
        result = stage_mod.analyze_blob(
            self._blob(apk_header),
            ArtifactKind.APK,
            [provider],
            extras={"package_name": "com.example.app"},
        )
        urls = {s.url for s in result.detected_sources}
        self.assertTrue(
            any("play.google.com" in u for u in urls),
            f"expected Play Store URL, got {urls}",
        )

    def test_blob_without_markers_yields_no_sources(self) -> None:
        result = stage_mod.analyze_blob(
            self._blob(b"nothing interesting here"),
            ArtifactKind.ELF,
            [sec.StringsSecretsProvider()],
        )
        # The strings provider runs but finds no secrets or source markers
        self.assertEqual(result.detected_sources, ())

    def test_no_supporting_providers_skips_source_detection(self) -> None:
        # No provider supports UNKNOWN + ELF detector → no runs → no sources read
        result = stage_mod.analyze_blob(
            self._blob(b"\x00github.com/foo/bar\x00"),
            ArtifactKind.UNKNOWN,
            [mit.ElfMitigationAuditProvider()],  # only supports ELF
        )
        self.assertEqual(result.runs, ())
        self.assertEqual(result.detected_sources, ())


if __name__ == "__main__":
    unittest.main()
