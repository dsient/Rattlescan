"""Content-based file type identification and extension validation."""

from __future__ import annotations

import mimetypes
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.detection import detect_file
from rattlescan.extractors import register
from rattlescan.models import Section
from rattlescan.utils import read_head


def extract_filetype(path: Path, ctx: ScanContext) -> Section:
    head = read_head(path, 4096)
    detection = ctx.detection or detect_file(path, head)
    ctx.detection = detection
    section = Section("File Type Identification", source="filetype")
    section.add("MIME Type", detection.mime or "unknown")
    section.add("Description", detection.description or "unknown")
    section.add("Family", detection.family)
    if detection.format_id:
        section.add("Built-in Signature", detection.format_id)
    if detection.encoding:
        section.add("Character Encoding", detection.encoding)
    section.add("Detection Source", detection.source)

    if head:
        preview = head[:32]
        section.add("Magic Bytes (hex)", preview.hex(" "))
        ascii_preview = "".join(chr(b) if 32 <= b < 127 else "." for b in preview)
        section.add("Magic Bytes (ascii)", ascii_preview)
    else:
        section.add("Magic Bytes", "empty file")

    ext = path.suffix.lower()
    section.add("Extension", ext or "(none)")
    guessed_mime, _guessed_encoding = mimetypes.guess_type(path.name)
    if guessed_mime:
        section.add("MIME by Extension", guessed_mime)

    if detection.extension_matches is False:
        expected = (
            ", ".join(e or "(no extension)" for e in detection.expected_extensions) or "different"
        )
        section.warn(
            "Extension Mismatch",
            f"Content is {detection.mime}, but file extension is {ext or '(none)'}",
            f"Expected extension(s): {expected}",
        )
    elif detection.extension_matches is True and ext:
        section.add("Extension Check", "matches detected content type")
    elif not ext and detection.family not in {"text", "empty", "executable", "binary", "unknown"}:
        section.warn("Missing Extension", f"Content is {detection.mime}")
    return section


register("filetype", extract_filetype, "MIME/type detection with extension mismatch checks")
