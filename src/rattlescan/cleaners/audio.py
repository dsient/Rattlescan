"""Audio/video metadata stripping using mutagen."""

from __future__ import annotations

import contextlib
import shutil
import struct
from pathlib import Path

from rattlescan.cleaners import StripOptions, StripResult

try:
    import mutagen

    MUTAGEN_AVAILABLE = True
except ImportError:  # pragma: no cover
    mutagen = None  # type: ignore[assignment]
    MUTAGEN_AVAILABLE = False


def _truncate_trailing_tags(path: Path) -> list[str]:
    """Remove trailing ID3v1 and APEv2 tags that mutagen may leave behind."""
    removed: list[str] = []
    for _ in range(4):
        size = path.stat().st_size
        if size < 128:
            break
        with path.open("r+b") as handle:
            handle.seek(max(0, size - 128))
            tail = handle.read(128)
            if tail[:3] == b"TAG":
                handle.truncate(size - 128)
                removed.append("ID3v1")
                continue
            if size >= 32:
                handle.seek(size - 32)
                footer = handle.read(32)
                if footer[:8] == b"APETAGEX":
                    _version, tag_size, _item_count, flags = struct.unpack_from("<IIII", footer, 8)
                    if tag_size >= 32 and tag_size <= size:
                        total = tag_size + (32 if flags & 0x80000000 else 0)
                        total = min(total, size)
                        handle.truncate(size - total)
                        removed.append("APEv2")
                        continue
        break
    return removed


def clean_audio(src: Path, out: Path, options: StripOptions) -> StripResult:
    if not MUTAGEN_AVAILABLE:
        return StripResult(False, "audio", "mutagen is not installed")
    try:
        shutil.copyfile(src, out)
    except OSError as exc:
        return StripResult(False, "audio", f"copy failed: {exc}")
    try:
        audio = mutagen.File(str(out))
    except Exception as exc:
        out.unlink(missing_ok=True)
        return StripResult(False, "audio", f"mutagen could not parse file: {exc}")
    if audio is None:
        out.unlink(missing_ok=True)
        return StripResult(
            False,
            "audio/video",
            "container format is not supported by mutagen (e.g. MKV/AVI); use ffmpeg/exiftool for this format",
        )
    details: list[str] = []
    had_tags = bool(getattr(audio, "tags", None))
    if had_tags:
        tags = getattr(audio, "tags", None)
        if isinstance(tags, dict):
            details.append(f"Removed {len(tags)} tag field(s)")
        try:
            audio.delete()
            audio.save()
        except Exception as exc:
            with contextlib.suppress(OSError):
                out.unlink(missing_ok=True)
            return StripResult(False, "audio", f"failed to remove tags: {exc}")
    trailing = _truncate_trailing_tags(out)
    if trailing:
        details.append("Removed trailing tag(s): " + ", ".join(trailing))
    if not had_tags and not trailing:
        return StripResult(
            True,
            "audio",
            "No embedded tags found; clean copy written",
            "mutagen tag deletion",
            details,
        )
    return StripResult(
        True, "audio", "Audio/video metadata stripped", "mutagen tag deletion", details
    )
