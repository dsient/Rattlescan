"""Generic binary fallback, embedded signatures and trailing-data detection."""

from __future__ import annotations

import struct
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

EMBEDDED_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x7fELF", "ELF executable"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"GIF89a", "GIF image"),
    (b"GIF87a", "GIF image"),
    (b"RIFF", "RIFF container"),
    (b"\x1f\x8b", "gzip stream"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document"),
    (b"fLaC", "FLAC audio"),
    (b"OggS", "Ogg stream"),
    (b"\x00asm", "WebAssembly module"),
)


def _scan_embedded(data: bytes, limit: int = 30) -> list[tuple[int, str]]:
    found: dict[int, str] = {}
    for signature, label in EMBEDDED_SIGNATURES:
        start = 0
        while len(found) < limit * 3:
            index = data.find(signature, start)
            if index < 0:
                break
            if index > 0 and index not in found:
                found[index] = label
            start = index + 1
    return sorted(found.items())[:limit]


def _trailing_bytes(
    path: Path, data: bytes, family: str, format_id: str | None
) -> tuple[int, str] | None:
    size = len(data)
    if format_id == "jpeg" or (family == "image" and data[:3] == b"\xff\xd8\xff"):
        marker = data.rfind(b"\xff\xd9")
        if marker != -1:
            trailing = size - (marker + 2)
            if trailing > 0:
                return trailing, "bytes after JPEG EOI marker"
    elif format_id == "png" or data.startswith(b"\x89PNG\r\n\x1a\n"):
        marker = data.rfind(b"IEND")
        if marker != -1 and marker + 8 <= size:
            trailing = size - (marker + 8)
            if trailing > 0:
                return trailing, "bytes after PNG IEND chunk"
    elif family == "pdf" or data.startswith(b"%PDF-"):
        marker = data.rfind(b"%%EOF")
        if marker != -1:
            trailing = size - (marker + 5)
            if trailing > 0:
                return trailing, "bytes after PDF %%EOF marker"
    elif data.startswith(b"PK\x03\x04"):
        # Locate end-of-central-directory record and its comment length.
        eocd = data.rfind(b"PK\x05\x06")
        if eocd != -1 and eocd + 22 <= size:
            comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
            end = eocd + 22 + comment_len
            trailing = size - end
            if trailing > 0:
                return trailing, "bytes after ZIP end-of-central-directory"
    return None


def extract_generic(path: Path, ctx: ScanContext) -> Section | None:
    family = ctx.family
    is_generic = family in {"binary", "unknown", "empty"}
    if not is_generic and not ctx.options.deep:
        return None
    if family == "text" and not ctx.options.deep:
        return None
    section = Section("Generic Binary Analysis", source="generic")
    try:
        size = path.stat().st_size
        if ctx.options.deep and size > 64 * 1024 * 1024:
            data = path.open("rb").read(64 * 1024 * 1024)
            section.add("Deep Analysis Scope", "first 64 MiB sampled")
        else:
            data = path.read_bytes()
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", str(exc), "warning")
        return section

    if is_generic:
        section.add(
            "Format Handler",
            "No format-specific parser matched — generic filesystem, hash, entropy and optional string analysis still apply",
        )
        if not data:
            section.add("Content", "empty")
            return section
        section.add("First 64 Bytes (hex)", data[:64].hex(" "))

    trailing = _trailing_bytes(path, data, family, ctx.format_id)
    if trailing:
        count, description = trailing
        section.warn(
            "Trailing Data",
            f"{count:,} {description}",
            "Data appended after the logical end of the file can hide payloads or be an intentional polyglot",
        )

    if ctx.options.deep and data:
        found = _scan_embedded(data, limit=ctx.options.max_container_entries)
        if found:
            section.warn(
                "Embedded File Signatures",
                f"{len(found)} signature(s) found at non-zero offsets",
                "May indicate embedded files, polyglots or hidden/appended content",
            )
            for offset, label in found:
                section.add(f"Embedded @0x{offset:08x}", label)
        else:
            section.add("Embedded File Signatures", "none matched")
    return section


register(
    "generic", extract_generic, "generic binary fallback, trailing data and embedded signatures"
)
