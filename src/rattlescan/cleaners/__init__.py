"""Metadata stripping/cleaning dispatch."""

from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from rattlescan.detection import detect_file

Cleaner = object  # forward reference helper for type checkers


@dataclass(slots=True)
class StripOptions:
    keep_icc: bool = True
    keep_orientation: bool = True
    strip_embedded: bool = False
    password: str | None = None


@dataclass(slots=True)
class StripResult:
    success: bool
    format_id: str
    message: str
    method: str = ""
    details: list[str] = field(default_factory=list)


def _unsupported(format_id: str, reason: str) -> StripResult:
    return StripResult(False, format_id, reason)


def strip_file(src: Path, dst: Path, options: StripOptions | None = None) -> StripResult:
    """Strip embedded metadata from ``src`` into ``dst`` atomically."""
    options = options or StripOptions()
    src = Path(src)
    dst = Path(dst)
    if not src.exists():
        return StripResult(False, "unknown", f"source not found: {src}")
    if not src.is_file():
        return StripResult(False, "unknown", f"not a regular file: {src}")

    detection = detect_file(src)
    fmt = detection.format_id or ""
    family = detection.family
    mime = (detection.mime or "").lower()

    # Late imports avoid loading every cleaner for simple commands.
    from rattlescan.cleaners import archive, audio, image, office, pdf

    result: StripResult
    if family == "image":
        is_svg = mime == "image/svg+xml" or src.suffix.lower() == ".svg"
        result = _run_cleaner(
            image.clean_image,
            src,
            dst,
            options,
            fmt="svg" if is_svg else fmt,
        )
    elif family == "pdf" or fmt == "pdf":
        result = _run_cleaner(pdf.clean_pdf, src, dst, options)
    elif family in {"audio", "video"}:
        result = _run_cleaner(audio.clean_audio, src, dst, options)
    elif family == "document" or fmt in {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}:
        if fmt.startswith("odf-") or mime.startswith("application/vnd.oasis.opendocument."):
            result = _run_cleaner(office.clean_odf, src, dst, options)
        elif fmt == "epub" or mime == "application/epub+zip":
            result = _run_cleaner(office.clean_epub, src, dst, options)
        elif (
            fmt in {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}
            or mime.startswith("application/vnd.openxmlformats-officedocument")
            or mime.startswith("application/vnd.ms-")
        ):
            result = _run_cleaner(office.clean_ooxml, src, dst, options)
        else:
            result = _unsupported(
                fmt or "document",
                "metadata cleaning for legacy binary Office documents is not supported (convert to OOXML/ODF first)",
            )
    elif family == "archive" or fmt in {"zip", "gzip", "tar"}:
        if fmt in {"zip", "jar", "apk", "whl"} or src.suffix.lower() in {
            ".zip",
            ".jar",
            ".apk",
            ".whl",
        }:
            result = _run_cleaner(archive.clean_zip, src, dst, options)
        else:
            result = _run_cleaner(archive.clean_compressed, src, dst, options)
    elif family in {"binary", "unknown"}:
        if fmt == "sqlite" or family == "database":
            result = _unsupported(
                "sqlite", "SQLite databases have no removable metadata tags; use VACUUM securely"
            )
        else:
            result = _unsupported(
                fmt or family, f"no embedded metadata cleaner for {detection.mime or family}"
            )
    else:
        result = _unsupported(
            fmt or family, f"no embedded metadata cleaner for {detection.mime or family}"
        )
    return result


def _run_cleaner(
    cleaner,
    src: Path,
    dst: Path,
    options: StripOptions,
    *,
    fmt: str | None = None,
) -> StripResult:
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_mode = stat.S_IMODE(src.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".clean", dir=dst.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        if fmt is not None:
            result = cleaner(src, tmp_path, options, fmt)
        else:
            result = cleaner(src, tmp_path, options)
        if not result.success:
            tmp_path.unlink(missing_ok=True)
            return result
        os.chmod(tmp_path, src_mode)
        with tmp_path.open("r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp_path, dst)
        return result
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        return StripResult(False, "error", f"cleaning failed: {type(exc).__name__}: {exc}")
