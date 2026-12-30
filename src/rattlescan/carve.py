"""Simple bounded file carving for common embedded formats."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

MAX_CARVE_SIZE = 64 * 1024 * 1024
MAX_CARVES = 100


@dataclass(slots=True)
class CarvedItem:
    offset: int
    format_id: str
    size: int
    extension: str
    output: str | None = None
    bounded: bool = True
    note: str | None = None


def _find_jpeg_end(data: bytes, start: int) -> int | None:
    end = data.find(b"\xff\xd9", start + 2)
    if end == -1:
        return None
    return end + 2


def _find_png_end(data: bytes, start: int) -> int | None:
    index = data.find(b"IEND", start + 8)
    if index == -1:
        return None
    end = index + 8
    return end if end <= len(data) else None


def _find_gif_end(data: bytes, start: int) -> int | None:
    end = data.find(b"\x3b", start + 6)
    if end == -1:
        return None
    return end + 1


def _find_pdf_end(data: bytes, start: int) -> int | None:
    end = data.find(b"%%EOF", start + 5)
    if end == -1:
        return None
    return end + 5


def _find_zip_end(data: bytes, start: int) -> int | None:
    eocd = data.find(b"PK\x05\x06", start)
    if eocd == -1 or eocd + 22 > len(data):
        return None
    comment_len = struct.unpack_from("<H", data, eocd + 20)[0]
    end = eocd + 22 + comment_len
    return end if end <= len(data) else None


CARVERS: tuple[tuple[bytes, str, str, object], ...] = (
    (b"\xff\xd8\xff", "jpeg", ".jpg", _find_jpeg_end),
    (b"\x89PNG\r\n\x1a\n", "png", ".png", _find_png_end),
    (b"GIF89a", "gif", ".gif", _find_gif_end),
    (b"GIF87a", "gif", ".gif", _find_gif_end),
    (b"%PDF-", "pdf", ".pdf", _find_pdf_end),
    (b"PK\x03\x04", "zip", ".zip", _find_zip_end),
    (b"\x1f\x8b\x08", "gzip", ".gz", None),
    (b"\x7fELF", "elf", ".elf", None),
    (b"SQLite format 3\x00", "sqlite", ".sqlite", None),
)


def carve_file(
    src: Path,
    output_dir: Path | None = None,
    *,
    dry_run: bool = False,
    max_size: int = MAX_CARVE_SIZE,
    max_items: int = MAX_CARVES,
) -> tuple[list[CarvedItem], list[str]]:
    """Find bounded embedded files (JPEG/PNG/GIF/PDF/ZIP) and optionally write them."""
    data = src.read_bytes()
    items: list[CarvedItem] = []
    errors: list[str] = []
    seen_ranges: set[tuple[int, int]] = set()
    for signature, format_id, extension, end_finder in CARVERS:
        search_from = 0
        while len(items) < max_items:
            offset = data.find(signature, search_from)
            if offset == -1:
                break
            search_from = offset + 1
            if end_finder is not None:
                end = end_finder(data, offset)
                if end is None or end <= offset:
                    continue
                if end - offset > max_size:
                    errors.append(
                        f"{format_id} at 0x{offset:x} exceeds max carve size ({end - offset:,} bytes); skipped"
                    )
                    continue
                bounded = True
                note = None
            else:
                end = len(data)
                if end - offset > max_size:
                    end = offset + max_size
                bounded = False
                note = "no reliable end marker; carved to end of input (or max carve size)"
            if (offset, end) in seen_ranges:
                continue
            seen_ranges.add((offset, end))
            if offset == 0 and end == len(data):
                note = (note + "; " if note else "") + "matches entire input file"
            output_path = None
            if output_dir is not None and not dry_run:
                output_dir.mkdir(parents=True, exist_ok=True)
                output_path = str(output_dir / f"carved_{offset:08x}{extension}")
                Path(output_path).write_bytes(data[offset:end])
            items.append(
                CarvedItem(
                    offset=offset,
                    format_id=format_id,
                    size=end - offset,
                    extension=extension,
                    output=output_path,
                    bounded=bounded,
                    note=note,
                )
            )
    items.sort(key=lambda item: item.offset)
    return items, errors
