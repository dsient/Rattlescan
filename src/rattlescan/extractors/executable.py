"""Executable metadata: ELF, PE, Mach-O, WebAssembly and Java class files."""

from __future__ import annotations

import math
import struct
from datetime import UTC, datetime
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

ELF_MACHINES = {
    2: "SPARC",
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    22: "S/390",
    40: "ARM",
    42: "SuperH",
    43: "SPARC V9",
    50: "IA-64",
    62: "x86-64",
    183: "AArch64",
    243: "RISC-V",
    258: "LoongArch",
}
ELF_TYPES = {1: "relocatable object", 2: "executable", 3: "shared object / PIE", 4: "core dump"}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [data.count(value) for value in range(256)]
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts if c)


def _extract_elf(path: Path, section: Section) -> None:
    data = path.read_bytes()
    if len(data) < 52:
        section.add("ELF Header", "truncated")
        return
    ei_class = data[4]
    ei_data = data[5]
    is64 = ei_class == 2
    endian = "<" if ei_data == 1 else ">"
    section.add("Class", "64-bit" if is64 else "32-bit")
    section.add("Endianness", "little" if ei_data == 1 else "big")
    if section.find("Format") is None:
        section.add("Format", "ELF")

    if is64:
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        e_entry, e_phoff, e_shoff = struct.unpack_from(endian + "QQQ", data, 24)
        e_flags = struct.unpack_from(endian + "I", data, 48)[0]
        _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHHHHH", data, 52
        )
    else:
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        e_entry, e_phoff, e_shoff, e_flags = struct.unpack_from(endian + "IIII", data, 24)
        _e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            endian + "HHHHHH", data, 40
        )
    section.add("Object Type", ELF_TYPES.get(e_type, f"type {e_type}"))
    section.add("Architecture", ELF_MACHINES.get(e_machine, f"machine {e_machine}"))
    section.add("Entry Point", f"0x{e_entry:016x}" if is64 else f"0x{e_entry:08x}")
    section.add("Program Headers", e_phnum)
    section.add("Section Headers", e_shnum)
    section.add("ABI/Flags", f"0x{e_flags:x}")

    interpreter = None
    gnu_stack_flags = None
    has_relro = False
    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        if offset + e_phentsize > len(data) or e_phentsize < (56 if is64 else 32):
            break
        if is64:
            p_type, p_flags = struct.unpack_from(endian + "II", data, offset)
            p_offset, p_filesz = (
                struct.unpack_from(endian + "QQ", data, offset + 8)[0],
                struct.unpack_from(endian + "Q", data, offset + 32)[0],
            )
        else:
            p_type = struct.unpack_from(endian + "I", data, offset)[0]
            p_offset, p_filesz = (
                struct.unpack_from(endian + "II", data, offset + 4)[0],
                struct.unpack_from(endian + "I", data, offset + 16)[0],
            )
            p_flags = struct.unpack_from(endian + "I", data, offset + 24)[0]
        if p_type == 3 and p_filesz:
            raw = data[p_offset : p_offset + p_filesz]
            interpreter = raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        elif p_type == 0x6474E551:
            gnu_stack_flags = p_flags
        elif p_type == 0x6474E552:
            has_relro = True
    if interpreter:
        section.add("Interpreter", interpreter)
        if e_type == 3:
            section.add("PIE", "yes (position-independent executable)")

    if gnu_stack_flags is not None:
        executable_stack = bool(gnu_stack_flags & 0x1)
        if executable_stack:
            section.warn(
                "Non-Executable Stack", "no - GNU_STACK is executable", "W^X mitigation missing"
            )
        else:
            section.add("Non-Executable Stack", "yes (GNU_STACK has no execute flag)")
    else:
        section.add("GNU_STACK Header", "absent")

    section.add("RELRO", "present (full or partial)" if has_relro else "absent")

    # Section headers: names, debug symbols, build-id, compiler comment.
    shstrtab_offset = 0
    section_headers: list[tuple[int, int, int, int, int]] = []
    for index in range(e_shnum):
        offset = e_shoff + index * e_shentsize
        if offset + e_shentsize > len(data) or e_shentsize < (64 if is64 else 40):
            break
        if is64:
            sh_name, sh_type = struct.unpack_from(endian + "II", data, offset)
            sh_offset, sh_size = struct.unpack_from(endian + "QQ", data, offset + 24)
        else:
            sh_name, sh_type = struct.unpack_from(endian + "II", data, offset)
            sh_offset, sh_size = struct.unpack_from(endian + "II", data, offset + 16)
        section_headers.append((sh_name, sh_type, sh_offset, sh_size, 0))
        if index == e_shstrndx:
            shstrtab_offset, _shstrtab_size = sh_offset, sh_size

    def _sh_name(index: int) -> str:
        entry = section_headers[index]
        name_offset = entry[0]
        start = shstrtab_offset + name_offset
        if start >= len(data):
            return ""
        end = data.find(b"\x00", start)
        if end == -1:
            end = min(start + 64, len(data))
        return data[start:end].decode("utf-8", errors="replace")

    names = []
    symbol_table = False
    debug_info = False
    for index in range(len(section_headers)):
        name = _sh_name(index)
        names.append(name)
        if name == ".symtab":
            symbol_table = True
        if name.startswith(".debug_info") or name.startswith(".debug_"):
            debug_info = True
    if section_headers:
        if not symbol_table:
            section.add("Symbols", "stripped (no .symtab)")
        else:
            section.add("Symbols", "present (.symtab)")
        if debug_info:
            section.warn("Debug Information", "present (.debug_* sections)")
        section.add("Sections", ", ".join(names[:25]) + ("..." if len(names) > 25 else ""))

    for index, (_, _sh_type, sh_offset, sh_size, _) in enumerate(section_headers):
        name = names[index] if index < len(names) else ""
        if name == ".note.gnu.build-id" and sh_size:
            note = data[sh_offset : sh_offset + sh_size]
            pos = 0
            while pos + 12 <= len(note):
                namesz, descsz, note_type = struct.unpack_from(endian + "III", note, pos)
                pos += 12
                note_name = note[pos : pos + namesz].rstrip(b"\x00")
                pos += (namesz + 3) & ~3
                desc = note[pos : pos + descsz]
                pos += (descsz + 3) & ~3
                if note_name == b"GNU" and note_type == 3:
                    section.add("Build ID", desc.hex())
                    break
        elif name == ".comment" and sh_size:
            comment = data[sh_offset : sh_offset + min(sh_size, 4096)]
            strings = [
                s.decode("utf-8", errors="replace") for s in comment.split(b"\x00") if s.strip()
            ]
            if strings:
                unique = list(dict.fromkeys(strings))
                section.add("Compiler / Toolchain Comments", "; ".join(unique[:8]))


def _extract_pe(path: Path, section: Section) -> None:
    data = path.read_bytes()
    if len(data) < 64:
        section.add("PE Header", "truncated")
        return
    section.add("Format", "PE (Portable Executable)")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_offset + 24 > len(data) or data[pe_offset : pe_offset + 4] != b"PE\x00\x00":
        section.add("PE Header", "signature missing")
        return
    machine, num_sections, timestamp = struct.unpack_from("<HHI", data, pe_offset + 4)
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
    machines = {
        0x14C: "x86 (i386)",
        0x8664: "x86-64",
        0x1C0: "ARM",
        0x1C4: "ARMv7",
        0xAA64: "ARM64",
        0x200: "IA-64",
    }
    section.add("Machine", machines.get(machine, f"0x{machine:04x}"))
    if characteristics & 0x2000:
        section.add("Kind", "DLL")
    elif characteristics & 0x0002:
        section.add("Kind", "Executable")
    else:
        section.add("Kind", "Object / other")
    if characteristics & 0x0020:
        section.add("Large Address Aware", "yes")

    try:
        compiled = datetime.fromtimestamp(timestamp, UTC).isoformat()
        section.add("COFF Timestamp", f"{compiled} (unix {timestamp})")
        if timestamp == 0:
            section.warn("COFF Timestamp", "zero - reproducible build or deliberately cleared")
        elif timestamp > datetime.now(UTC).timestamp() + 86400:
            section.warn("COFF Timestamp", f"{compiled} is in the future")
    except OverflowError, OSError, ValueError:
        section.add("COFF Timestamp", f"invalid ({timestamp})")

    opt_offset = pe_offset + 24
    if optional_size >= 2 and opt_offset + 2 <= len(data):
        magic = struct.unpack_from("<H", data, opt_offset)[0]
        is_pe32plus = magic == 0x20B
        section.add(
            "Optional Header",
            "PE32+" if is_pe32plus else "PE32" if magic == 0x10B else f"0x{magic:x}",
        )
        if opt_offset + 72 <= len(data):
            subsystem = struct.unpack_from("<H", data, opt_offset + 68)[0]
            dll_chars = struct.unpack_from("<H", data, opt_offset + 70)[0]
            subsystems = {
                1: "native",
                2: "Windows GUI",
                3: "Windows console",
                7: "POSIX console",
                9: "Windows CE",
                10: "EFI application",
                11: "EFI boot service",
                12: "EFI runtime",
                14: "Xbox",
            }
            section.add("Subsystem", subsystems.get(subsystem, f"code {subsystem}"))
            features = []
            if dll_chars & 0x0040:
                features.append("ASLR")
            if dll_chars & 0x0020:
                features.append("high-entropy ASLR")
            if dll_chars & 0x0100:
                features.append("DEP/NX")
            if dll_chars & 0x4000:
                features.append("CFG")
            if dll_chars & 0x0080:
                features.append("force integrity")
            section.add(
                "DLL Characteristics", ", ".join(features) if features else f"0x{dll_chars:04x}"
            )
            if not (dll_chars & 0x0040):
                section.warn("ASLR", "not enabled")
            if not (dll_chars & 0x0100):
                section.warn("DEP/NX", "not enabled")
        # CLR/.NET data directory entry.
        dirs_offset = 112 if is_pe32plus else 96
        if optional_size >= dirs_offset + 15 * 8 and opt_offset + dirs_offset + 15 * 8 <= len(data):
            clr_rva, clr_size = struct.unpack_from("<II", data, opt_offset + dirs_offset + 14 * 8)
            if clr_rva and clr_size:
                section.add("Managed Code", ".NET CLR assembly")

    sections_offset = opt_offset + optional_size
    sections: list[tuple[str, int, int, int]] = []
    for index in range(num_sections):
        offset = sections_offset + index * 40
        if offset + 40 > len(data):
            break
        raw_name = data[offset : offset + 8].split(b"\x00", 1)[0]
        name = raw_name.decode("utf-8", errors="replace")
        virtual_size, _virtual_address, raw_size, raw_offset = struct.unpack_from(
            "<IIII", data, offset + 8
        )
        sections.append((name, raw_size, raw_offset, virtual_size))
    if sections:
        section.add(
            "Sections", ", ".join(f"{name} ({size:,} B)" for name, size, _, _ in sections[:20])
        )
        highest_end = 0
        suspicious = []
        for name, raw_size, raw_offset, _ in sections:
            end = raw_offset + raw_size
            highest_end = max(highest_end, end)
            if raw_offset + raw_size <= len(data) and raw_size:
                ent = _entropy(data[raw_offset:end])
                if ent > 7.5 and raw_size > 4096:
                    suspicious.append(f"{name} ({ent:.2f})")
            lowered = name.lower()
            if any(marker in lowered for marker in ("upx", "mpress", "themida", "vmp", "packed")):
                section.warn("Packer Indicator", f"section name {name!r} looks like a packer")
        if suspicious:
            section.warn(
                "High-Entropy Sections", ", ".join(suspicious), "May indicate packing or encryption"
            )
        overlay = len(data) - highest_end
        if overlay > 0:
            section.warn(
                "Overlay Data",
                f"{overlay:,} bytes after the last section",
                "Overlay data can contain appended payloads or installer data",
            )


def _extract_macho(path: Path, section: Section) -> None:
    data = path.read_bytes()
    if len(data) < 28:
        section.add("Mach-O Header", "truncated")
        return
    section.add("Format", "Mach-O")
    magic = data[:4]
    endian = "<" if magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe") else ">"
    is64 = magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    if magic == b"\xca\xfe\xba\xbe":
        section.add("Format", "Mach-O universal (fat) binary")
        return
    cputype, _cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        endian + "IIIIII", data, 4
    )
    arches = {
        7: "x86",
        0x01000007: "x86-64",
        12: "ARM",
        0x0100000C: "ARM64",
        18: "PowerPC",
        0x01000012: "PowerPC64",
    }
    filetypes = {
        1: "object",
        2: "executable",
        3: "fixed VM library",
        4: "core",
        5: "preload",
        6: "dynamic library",
        7: "dynamic linker",
        8: "bundle",
        10: "dSYM companion",
    }
    section.add("Architecture", arches.get(cputype, f"cpu {cputype:#x}"))
    section.add("Class", "64-bit" if is64 else "32-bit")
    section.add("File Type", filetypes.get(filetype, f"type {filetype}"))
    section.add("Load Commands", ncmds)
    if flags & 0x20000:
        section.add("PIE", "yes")
    if flags & 0x200000:
        section.add("No Undefined Symbols", "yes")

    offset = 32 if is64 else 28
    end = min(len(data), offset + sizeofcmds)
    uuid = None
    code_signature = None
    for _ in range(min(ncmds, 512)):
        if offset + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            break
        if cmd == 0x1B and cmdsize >= 24:
            uuid = data[offset + 8 : offset + 24].hex()
        elif cmd == 0x1D and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(endian + "II", data, offset + 8)
            code_signature = f"yes ({dataoff:,} offset, {datasize:,} bytes)"
        elif cmd == 0x32 and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(endian + "II", data, offset + 8)
            section.add("Code Signature", f"ad-hoc/embedded ({datasize:,} bytes)")
        offset += cmdsize
    if uuid:
        section.add("UUID", uuid)
    if code_signature and section.find("Code Signature") is None:
        section.add("Code Signature", code_signature)


def _extract_wasm(path: Path, section: Section) -> None:
    data = path.read_bytes()
    section.add("Format", "WebAssembly module")
    if len(data) < 8:
        section.add("WASM Header", "truncated")
        return
    version = struct.unpack_from("<I", data, 4)[0]
    section.add("Version", version)
    section_names = {
        0: "custom",
        1: "type",
        2: "import",
        3: "function",
        4: "table",
        5: "memory",
        6: "global",
        7: "export",
        8: "start",
        9: "element",
        10: "code",
        11: "data",
        12: "data count",
    }
    counts: dict[str, int] = {}
    offset = 8
    custom_names: list[str] = []
    while offset < len(data):
        section_id = data[offset]
        offset += 1
        size = 0
        shift = 0
        while offset < len(data):
            byte = data[offset]
            offset += 1
            size |= (byte & 0x7F) << shift
            if not byte & 0x80:
                break
            shift += 7
        payload = data[offset : offset + size]
        name = section_names.get(section_id, f"section {section_id}")
        counts[name] = counts.get(name, 0) + 1
        if section_id == 0 and payload:
            name_len = 0
            p = 0
            shift = 0
            while p < len(payload):
                byte = payload[p]
                p += 1
                name_len |= (byte & 0x7F) << shift
                if not byte & 0x80:
                    break
                shift += 7
            custom = payload[p : p + name_len].decode("utf-8", errors="replace")
            if custom:
                custom_names.append(custom)
        offset += size
    section.add("Sections", counts)
    if custom_names:
        section.add("Custom Sections", ", ".join(dict.fromkeys(custom_names))[:300])


def _extract_java_class(path: Path, section: Section) -> None:
    data = path.read_bytes()
    section.add("Format", "Java class file")
    if len(data) < 10:
        section.add("Class Header", "truncated")
        return
    minor, major = struct.unpack_from(">HH", data, 4)
    section.add("Class File Version", f"{major}.{minor} (Java {major - 44})")


def extract_executable(path: Path, ctx: ScanContext) -> Section | None:
    if ctx.family != "executable":
        return None
    section = Section("Executable Metadata", source="executable")
    fmt = ctx.format_id or ""
    mime = ctx.mime or ""
    if fmt == "elf" or "elf" in mime:
        _extract_elf(path, section)
    elif fmt in {"pe", "mz"} or "portable-executable" in mime or "dosexec" in mime:
        _extract_pe(path, section)
    elif fmt in {"macho", "macho-fat"}:
        _extract_macho(path, section)
    elif fmt == "wasm":
        _extract_wasm(path, section)
    elif fmt == "class":
        _extract_java_class(path, section)
    else:
        section.add(
            "Note", "No format-specific executable parser available; generic analysis applied"
        )
    return section


register(
    "executable", extract_executable, "ELF/PE/Mach-O/WASM/Java-class headers and hardening flags"
)
