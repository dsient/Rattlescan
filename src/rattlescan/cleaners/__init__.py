"""Metadata stripping/cleaning dispatch."""

from __future__ import annotations

import os
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from rattlescan.detection import detect_file
from rattlescan.models import Detection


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


@dataclass(slots=True)
class CleanerPlan:
    cleaner: Any | None = None
    format_arg: str | None = None
    format_id: str = "unknown"
    reason: str | None = None


def _unsupported(format_id: str, reason: str) -> StripResult:
    return StripResult(False, format_id, reason)


def plan_cleaner(src: Path, detection: Detection) -> CleanerPlan:
    """Choose a cleaner for detected content without writing anything."""
    fmt = detection.format_id or ""
    family = detection.family
    mime = (detection.mime or "").lower()
    from rattlescan.cleaners import archive, audio, image, office, pdf

    if family == "image":
        is_svg = mime == "image/svg+xml" or src.suffix.lower() == ".svg"
        return CleanerPlan(
            cleaner=image.clean_image,
            format_arg="svg" if is_svg else fmt,
            format_id=fmt or family,
        )
    if family == "pdf" or fmt == "pdf":
        return CleanerPlan(cleaner=pdf.clean_pdf, format_id=fmt or "pdf")
    if family in {"audio", "video"}:
        return CleanerPlan(cleaner=audio.clean_audio, format_id=fmt or family)
    if family == "document" or fmt in {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}:
        if fmt.startswith("odf-") or mime.startswith("application/vnd.oasis.opendocument."):
            return CleanerPlan(cleaner=office.clean_odf, format_id=fmt or "odf")
        if fmt == "epub" or mime == "application/epub+zip":
            return CleanerPlan(cleaner=office.clean_epub, format_id=fmt or "epub")
        if (
            fmt in {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}
            or mime.startswith("application/vnd.openxmlformats-officedocument")
            or mime.startswith("application/vnd.ms-")
        ):
            return CleanerPlan(cleaner=office.clean_ooxml, format_id=fmt or "ooxml")
        return CleanerPlan(
            format_id=fmt or "document",
            reason="metadata cleaning for legacy binary Office documents is not supported "
            "(convert to OOXML/ODF first)",
        )
    if family == "archive" or fmt in {"zip", "gzip", "tar"}:
        if fmt in {"zip", "jar", "apk", "whl"} or src.suffix.lower() in {
            ".zip",
            ".jar",
            ".apk",
            ".whl",
        }:
            return CleanerPlan(cleaner=archive.clean_zip, format_id=fmt or "zip")
        return CleanerPlan(cleaner=archive.clean_compressed, format_id=fmt or family)
    if family == "database" or fmt == "sqlite":
        return CleanerPlan(
            format_id="sqlite",
            reason="SQLite databases have no removable metadata tags; use VACUUM securely",
        )
    if family in {"binary", "unknown"}:
        return CleanerPlan(
            format_id=fmt or family,
            reason=f"no embedded metadata cleaner for {detection.mime or family}",
        )
    return CleanerPlan(
        format_id=fmt or family,
        reason=f"no embedded metadata cleaner for {detection.mime or family}",
    )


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
    plan = plan_cleaner(src, detection)
    if plan.cleaner is None:
        return _unsupported(plan.format_id, plan.reason or "no embedded metadata cleaner available")
    return _run_cleaner(
        plan.cleaner,
        src,
        dst,
        options,
        fmt=plan.format_arg,
    )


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
