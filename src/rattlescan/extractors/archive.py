"""Archive metadata: ZIP, TAR, gzip and other compressed containers."""

from __future__ import annotations

import bz2
import gzip
import lzma
import stat
import struct
import tarfile
import zipfile
from datetime import UTC, datetime
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section
from rattlescan.utils import human_size

COMPRESSION_METHODS = {
    0: "stored",
    8: "deflate",
    12: "bzip2",
    14: "lzma",
    93: "zstd",
    95: "xz",
}

GZIP_OS = {
    0: "FAT",
    1: "Amiga",
    2: "VMS",
    3: "Unix",
    7: "Macintosh",
    10: "TOPS-20",
    11: "NTFS",
    13: "Acorn RISCOS",
    255: "unknown",
}


def _zip_metadata(path: Path, ctx: ScanContext, section: Section) -> None:
    try:
        with zipfile.ZipFile(path) as archive:
            infos = archive.infolist()
    except (OSError, zipfile.BadZipFile) as exc:
        section.error = str(exc)
        section.add("Error", f"ZIP parse failed: {exc}", "warning")
        return
    files = [info for info in infos if not info.is_dir()]
    dirs = len(infos) - len(files)
    compressed = sum(info.compress_size for info in files)
    uncompressed = sum(info.file_size for info in files)
    section.add("Entries", f"{len(files)} file(s), {dirs} directory(ies)")
    section.add("Compressed Size", f"{compressed:,} bytes ({human_size(compressed)})")
    section.add("Uncompressed Size", f"{uncompressed:,} bytes ({human_size(uncompressed)})")
    if compressed:
        ratio = uncompressed / max(compressed, 1)
        section.add("Compression Ratio", f"{ratio:.2f}:1")
        if ratio > 100 and uncompressed > 100 * 1024 * 1024:
            section.warn(
                "Possible ZIP Bomb",
                f"expansion ratio {ratio:.1f}:1 to {human_size(uncompressed)}",
                "Inspect before extracting",
            )
    methods = sorted({info.compress_type for info in files})
    section.add(
        "Compression Methods",
        ", ".join(COMPRESSION_METHODS.get(m, str(m)) for m in methods) or "none",
    )

    encrypted = [info.filename for info in files if info.flag_bits & 0x1]
    if encrypted:
        section.warn("Encrypted Entries", f"{len(encrypted)} (e.g. {', '.join(encrypted[:5])})")

    unsafe: list[str] = []
    symlinks: list[str] = []
    for info in infos:
        name = info.filename
        normalized = name.replace("\\", "/")
        if normalized.startswith("/") or ".." in normalized.split("/"):
            unsafe.append(name)
        mode = info.external_attr >> 16
        if stat.S_ISLNK(mode):
            symlinks.append(name)
    if unsafe:
        section.critical(
            "Unsafe Entry Paths",
            f"{len(unsafe)} path traversal/absolute path(s): {', '.join(unsafe[:10])}",
            "Do not extract this archive blindly",
        )
    if symlinks:
        section.warn(
            "Symlink Entries", f"{len(symlinks)} symbolic link(s): {', '.join(symlinks[:10])}"
        )

    names = [info.filename for info in infos]
    duplicates = sorted({name for name in names if names.count(name) > 1})
    if duplicates:
        section.warn("Duplicate Entries", ", ".join(duplicates[:10]))
    try:
        with zipfile.ZipFile(path) as archive:
            comment = archive.comment
        if comment:
            text = comment.decode("utf-8", errors="replace")
            section.add("Archive Comment", text[:500] + ("..." if len(text) > 500 else ""))
    except Exception:
        pass
    timestamps = []
    for info in infos:
        try:
            timestamps.append(datetime(*info.date_time, tzinfo=UTC).timestamp())
        except ValueError:
            continue
    if timestamps:
        section.add("Earliest Entry Time", datetime.fromtimestamp(min(timestamps), UTC).isoformat())
        section.add("Latest Entry Time", datetime.fromtimestamp(max(timestamps), UTC).isoformat())

    if ctx.format_id == "apk":
        names_set = set(names)
        dex = [name for name in names if name.startswith("classes") and name.endswith(".dex")]
        abis = sorted(
            {
                name.split("/")[1]
                for name in names
                if name.startswith("lib/") and len(name.split("/")) > 2
            }
        )
        section.add("Android DEX Files", len(dex))
        if abis:
            section.add("Native Libraries ABIs", ", ".join(abis))
        signed = [
            name
            for name in names
            if name.startswith("META-INF/") and name.endswith((".RSA", ".DSA", ".EC", ".SF"))
        ]
        if signed:
            section.add("APK Signature Files", f"{len(signed)} present")
        if "AndroidManifest.xml" in names_set:
            section.add("AndroidManifest", "present (binary XML)")

    limit = (
        ctx.options.max_container_entries
        if ctx.options.deep
        else min(30, ctx.options.max_container_entries)
    )
    for info in files[:limit]:
        detail = f"{info.file_size:,} bytes → {info.compress_size:,} bytes"
        if info.flag_bits & 0x1:
            detail += " [encrypted]"
        section.add(f"Entry: {info.filename}", detail)
    if len(files) > limit:
        section.add(
            "Entries Not Listed", f"{len(files) - limit} additional entries (use --deep for more)"
        )


def _tar_metadata(path: Path, ctx: ScanContext, section: Section) -> bool:
    try:
        with tarfile.open(path, "r:*") as archive:
            try:
                members = archive.getmembers()
            except (tarfile.TarError, OSError) as exc:
                section.add("Error", f"TAR parse failed: {exc}", "warning")
                return True
    except tarfile.TarError, OSError:
        return False
    files = [member for member in members if member.isfile()]
    dirs = [member for member in members if member.isdir()]
    section.add("Entries", f"{len(files)} file(s), {len(dirs)} directory(ies)")
    section.add(
        "Uncompressed Size",
        f"{sum(m.size for m in files):,} bytes ({human_size(sum(m.size for m in files))})",
    )
    owners = sorted({member.uname for member in members if member.uname})
    if owners:
        section.add("Owner Names", ", ".join(owners[:20]))
    unsafe = [
        member.name
        for member in members
        if member.name.startswith("/") or ".." in member.name.replace("\\", "/").split("/")
    ]
    if unsafe:
        section.critical("Unsafe Entry Paths", f"{len(unsafe)}: {', '.join(unsafe[:10])}")
    links = [member.name for member in members if member.issym() or member.islnk()]
    if links:
        section.warn("Link Entries", f"{len(links)} symbolic/hard link(s)")
    devices = [
        member.name for member in members if member.ischr() or member.isblk() or member.isfifo()
    ]
    if devices:
        section.warn("Special Device Entries", f"{len(devices)} device/FIFO entry(ies)")
    timestamps = [member.mtime for member in members if member.mtime > 0]
    if timestamps:
        section.add("Earliest Entry Time", datetime.fromtimestamp(min(timestamps), UTC).isoformat())
        section.add("Latest Entry Time", datetime.fromtimestamp(max(timestamps), UTC).isoformat())
    limit = (
        ctx.options.max_container_entries
        if ctx.options.deep
        else min(30, ctx.options.max_container_entries)
    )
    for member in files[:limit]:
        section.add(f"Entry: {member.name}", f"{member.size:,} bytes, mode {member.mode:o}")
    if len(files) > limit:
        section.add(
            "Entries Not Listed", f"{len(files) - limit} additional entries (use --deep for more)"
        )
    return True


def _gzip_metadata(path: Path, section: Section) -> None:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            raw = handle.read(min(size, 8192))
            if size >= 8:
                handle.seek(-8 if size >= 8 else 0, 2)
                tail = handle.read(8)
            else:
                tail = b""
    except OSError as exc:
        section.add("Error", str(exc))
        return
    if len(raw) < 10:
        section.add("Gzip Header", "truncated")
        return
    if raw[:2] != b"\x1f\x8b":
        return
    method, flags, mtime, _xfl, os_byte = (
        raw[2],
        raw[3],
        struct.unpack("<I", raw[4:8])[0],
        raw[8],
        raw[9],
    )
    section.add("Compression Method", "deflate" if method == 8 else f"unknown ({method})")
    if flags & 0x1:
        section.add("Header Flags", "FTEXT")
    if mtime:
        section.add("Original Modification Time", datetime.fromtimestamp(mtime, UTC).isoformat())
    section.add("Original OS", GZIP_OS.get(os_byte, f"code {os_byte}"))
    offset = 10
    if flags & 0x4 and len(raw) >= offset + 2:
        xlen = struct.unpack("<H", raw[offset : offset + 2])[0]
        if offset + 2 + xlen <= len(raw):
            extra = raw[offset + 2 : offset + 2 + xlen]
            if len(extra) >= 4 and extra[:2] == b"RA":
                section.add("Original Filename", extra[4:].decode("utf-8", errors="replace"))
            offset += 2 + xlen
    if flags & 0x8:
        end = raw.find(b"\x00", offset)
        if end != -1:
            section.add("Original Filename", raw[offset:end].decode("utf-8", errors="replace"))
            offset = end + 1
    if flags & 0x10:
        end = raw.find(b"\x00", offset)
        if end != -1:
            comment = raw[offset:end].decode("utf-8", errors="replace")
            if comment:
                section.add("Original Comment", comment[:500])
            offset = end + 1
    if len(tail) == 8:
        crc32, isize = struct.unpack("<II", tail)
        section.add("Original Size (mod 2^32)", f"{isize:,} bytes ({human_size(isize)})")
        section.add("CRC32", f"0x{crc32:08x}")
    # Try decompression metadata safely (header check only).
    try:
        with gzip.open(path, "rb") as handle:
            handle.read(1)
        section.add("Gzip Stream", "valid (header and first bytes decompressed)")
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        section.warn("Gzip Stream", f"invalid stream: {exc}")


def _other_compressed(ctx: ScanContext, section: Section, path: Path) -> None:
    fmt = ctx.format_id or "unknown"
    if fmt == "bzip2":
        with path.open("rb") as handle:
            header = handle.read(10)
        section.add("Container", "bzip2 / bz2")
        if len(header) >= 4:
            section.add(
                "Block Size", f"{header[3] - 48} x 100 KiB" if 48 < header[3] <= 57 else "unknown"
            )
        try:
            with bz2.open(path, "rb") as handle:
                handle.read(1)
            section.add("Stream", "valid (first bytes decompressed)")
        except (OSError, EOFError) as exc:
            section.warn("Stream", f"invalid: {exc}")
    elif fmt == "xz":
        section.add("Container", "XZ / LZMA2")
        try:
            with lzma.open(path, "rb") as handle:
                handle.read(1)
            section.add("Stream", "valid (first bytes decompressed)")
        except (OSError, EOFError, lzma.LZMAError) as exc:
            section.warn("Stream", f"invalid: {exc}")
    elif fmt == "7z":
        section.add("Container", "7-Zip archive")
        try:
            import py7zr

            with py7zr.SevenZipFile(path) as archive:
                names = archive.getnames()
                needs_password_value = getattr(archive, "needs_password", False)
                needs_password = (
                    needs_password_value()
                    if callable(needs_password_value)
                    else bool(needs_password_value)
                )
            section.add("Entries", len(names))
            for name in names[: (ctx.options.max_container_entries if ctx.options.deep else 20)]:
                section.add(f"Entry: {name}", "")
            if needs_password:
                section.warn("Encryption", "archive requires a password")
        except ImportError:
            section.add("Listing", "install `rattlescan[archives]` for 7-Zip listing")
        except Exception as exc:
            section.add("Listing", f"could not list archive: {exc}")
    elif fmt == "rar":
        section.add("Container", "RAR archive")
        try:
            import rarfile

            with rarfile.RarFile(path) as archive:
                infos = archive.infolist()
            section.add("Entries", len(infos))
            if any(info.needs_password() for info in infos):
                section.warn("Encryption", "one or more entries are encrypted")
            for info in infos[: (ctx.options.max_container_entries if ctx.options.deep else 20)]:
                section.add(f"Entry: {info.filename}", f"{info.file_size:,} bytes")
        except ImportError:
            section.add("Listing", "install `rattlescan[archives]` for RAR listing")
        except Exception as exc:
            section.add("Listing", f"could not list archive: {exc}")
    elif fmt == "zstd":
        section.add("Container", "Zstandard compressed stream")
        try:
            import zstandard  # type: ignore[import-not-found]

            with (
                path.open("rb") as handle,
                zstandard.ZstdDecompressor().stream_reader(handle) as reader,
            ):
                reader.read(1)
            section.add("Stream", "valid (first bytes decompressed)")
        except ImportError:
            section.add("Stream", "install `zstandard` for stream validation")
        except Exception as exc:
            section.warn("Stream", f"invalid: {exc}")
    elif fmt == "compress":
        section.add("Container", "Unix compress (.Z) — legacy LZW")
    else:
        section.add("Container", fmt)


def extract_archive(path: Path, ctx: ScanContext) -> Section | None:
    if ctx.family != "archive":
        return None
    section = Section("Archive Metadata", source="archive")
    suffix = path.suffix.lower()
    fmt = ctx.format_id
    lower_name = path.name.lower()

    if fmt in {"zip", "jar", "apk", "whl"} or (
        fmt is None and suffix in {".zip", ".jar", ".apk", ".war", ".whl"}
    ):
        _zip_metadata(path, ctx, section)
        return section
    if (
        fmt == "tar"
        or lower_name.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz"))
    ) and _tar_metadata(path, ctx, section):
        return section
    if fmt == "gzip" or suffix in {".gz", ".tgz"}:
        _gzip_metadata(path, section)
        return section
    _other_compressed(ctx, section, path)
    return section


register(
    "archive", extract_archive, "ZIP/TAR/gzip headers, entry listing, traversal and bomb checks"
)
