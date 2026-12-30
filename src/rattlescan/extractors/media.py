"""Audio and video metadata via mutagen and optional ffprobe."""

from __future__ import annotations

import contextlib
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

try:
    import mutagen

    MUTAGEN_AVAILABLE = True
except ImportError:  # pragma: no cover - mutagen is a declared dependency
    mutagen = None  # type: ignore[assignment]
    MUTAGEN_AVAILABLE = False


def _format_tag_value(value: Any) -> str:
    if isinstance(value, list | tuple):
        parts = []
        for item in value:
            if hasattr(item, "data") and isinstance(item.data, bytes):
                parts.append(f"<embedded {type(item).__name__}, {len(item.data):,} bytes>")
            elif hasattr(item, "mime"):
                parts.append(f"<embedded {getattr(item, 'mime', type(item).__name__)}>")
            else:
                parts.append(_format_tag_value(item))
        return ", ".join(parts)
    if hasattr(value, "data") and isinstance(value.data, bytes):
        return f"<embedded {type(value).__name__}, {len(value.data):,} bytes>"
    text = str(value)
    return text if len(text) <= 300 else text[:300] + "..."


def _extract_mutagen(path: Path, section: Section) -> bool:
    if not MUTAGEN_AVAILABLE:
        section.add("Mutagen", "not installed - container/tag metadata unavailable")
        return False
    try:
        audio = mutagen.File(str(path))
    except Exception as exc:
        section.add("Mutagen", f"could not parse file: {exc}")
        return False
    if audio is None:
        section.add("Mutagen", "format not recognized by mutagen")
        return False

    info = getattr(audio, "info", None)
    if info is not None:
        try:
            length = getattr(info, "length", None)
            if length is not None:
                minutes, seconds = divmod(float(length), 60)
                section.add("Duration", f"{int(minutes):d}:{seconds:06.3f} ({length:.3f} seconds)")
            bitrate = getattr(info, "bitrate", None)
            if bitrate:
                section.add("Bitrate", f"{bitrate / 1000:.0f} kbps")
            sample_rate = getattr(info, "sample_rate", None)
            if sample_rate:
                section.add("Sample Rate", f"{sample_rate:,} Hz")
            channels = getattr(info, "channels", None)
            if channels:
                layout = {1: "mono", 2: "stereo"}.get(channels, f"{channels} channels")
                section.add("Channels", f"{channels} ({layout})")
            bits = getattr(info, "bits_per_sample", None)
            if bits:
                section.add("Bits per Sample", bits)
            codec = getattr(info, "codec", None)
            if codec:
                section.add("Codec", codec)
            for attr in ("frames", "frame_offset", "samples"):
                value = getattr(info, attr, None)
                if value is not None:
                    section.add(attr.replace("_", " ").title(), value)
        except Exception:
            pass
    fmt = getattr(audio, "mime", None) or [type(audio).__name__]
    if fmt:
        section.add("Mutagen Parser", ", ".join(fmt) if isinstance(fmt, list) else str(fmt))

    tag_source = None
    try:
        easy = mutagen.File(str(path), easy=True)
        if easy is not None and easy.tags:
            tag_source = easy.tags
    except Exception:
        tag_source = None
    if tag_source is None:
        tag_source = getattr(audio, "tags", None)
    if not tag_source:
        section.add("Tags", "no embedded tags")
        return True

    for key, value in tag_source.items():
        text = _format_tag_value(value)
        section.add(f"Tag: {key}", text)
        if (
            "cover" in str(key).lower()
            or "picture" in str(key).lower()
            or "apic" in str(key).lower()
        ):
            section.warn("Embedded Artwork", f"{key}: {text}")
    return True


def _ratio(value: Any) -> str | None:
    if not isinstance(value, str) or "/" not in value:
        return None
    numerator, denominator = value.split("/", 1)
    try:
        num = float(numerator)
        den = float(denominator)
        if den == 0:
            return None
        return f"{num / den:.3f}"
    except ValueError:
        return None


def _extract_ffprobe(path: Path, section: Section) -> bool:
    executable = shutil.which("ffprobe")
    if not executable:
        return False
    command = [
        executable,
        "-v",
        "error",
        "-print_format",
        "json",
        "-show_format",
        "-show_streams",
        str(path),
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        section.add("ffprobe", f"failed: {exc}")
        return False
    if completed.returncode != 0:
        message = completed.stderr.strip().splitlines()
        section.add(
            "ffprobe",
            f"failed (exit {completed.returncode}): {message[-1] if message else 'unknown error'}",
        )
        return False
    try:
        payload = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError as exc:
        section.add("ffprobe", f"invalid JSON: {exc}")
        return False

    fmt = payload.get("format") or {}
    if fmt.get("format_name"):
        section.add("Container", fmt.get("format_name"))
    if fmt.get("format_long_name"):
        section.add("Container Description", fmt.get("format_long_name"))
    if fmt.get("duration"):
        with contextlib.suppress(TypeError, ValueError):
            section.add("Container Duration", f"{float(fmt['duration']):.3f} seconds")
    if fmt.get("bit_rate"):
        with contextlib.suppress(TypeError, ValueError):
            section.add("Container Bitrate", f"{int(fmt['bit_rate']) / 1000:.0f} kbps")
    for key, value in (fmt.get("tags") or {}).items():
        if key.upper() == "ENCODER":
            section.add("Container Encoder", value)

    streams = payload.get("streams") or []
    for index, stream in enumerate(streams[:12]):
        kind = stream.get("codec_type", "stream")
        label = f"{kind}[{index}]"
        summary_parts = [str(stream.get("codec_name", "unknown"))]
        if stream.get("profile"):
            summary_parts.append(str(stream["profile"]))
        if stream.get("width") and stream.get("height"):
            summary_parts.append(f"{stream['width']}x{stream['height']}")
        if stream.get("avg_frame_rate"):
            fps = _ratio(stream["avg_frame_rate"])
            if fps:
                summary_parts.append(f"{fps} fps")
        if stream.get("sample_rate"):
            summary_parts.append(f"{stream['sample_rate']} Hz")
        if stream.get("channels"):
            summary_parts.append(f"{stream['channels']} ch")
        if stream.get("pix_fmt"):
            summary_parts.append(str(stream["pix_fmt"]))
        section.add(label, " | ".join(summary_parts))
        if stream.get("tags", {}).get("language"):
            section.add(f"{label} Language", stream["tags"]["language"])
        disposition = stream.get("disposition") or {}
        if disposition.get("attached_pic"):
            section.add(f"{label} Attached Picture", "yes (embedded cover art)")
        if disposition.get("default") and len(streams) > 1:
            section.add(f"{label} Default", "yes")
        for side_data in stream.get("side_data_list") or []:
            if "rotation" in side_data:
                section.add(f"{label} Rotation", f"{side_data['rotation']}°")
    return True


def extract_media(path: Path, ctx: ScanContext) -> list[Section] | None:
    if ctx.family not in {"audio", "video"}:
        return None
    sections: list[Section] = []
    main = Section("Audio/Video Metadata", source="media")
    found = _extract_mutagen(path, main)
    if ctx.family == "video" and not shutil.which("ffprobe"):
        main.add("Stream Analysis", "ffprobe not found on PATH - video stream details limited")
    sections.append(main)
    if ctx.options.use_external_tools and shutil.which("ffprobe"):
        streams = Section("Media Streams (ffprobe)", source="media:ffprobe")
        if _extract_ffprobe(path, streams):
            sections.append(streams)
    if not found and not ctx.options.use_external_tools:
        main.add("Note", "No media metadata could be extracted")
    return sections


register(
    "media", extract_media, "audio/video container, stream and tag metadata (mutagen + ffprobe)"
)
