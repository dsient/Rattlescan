"""High-level scanning orchestration."""

from __future__ import annotations

import stat
from collections.abc import Callable, Sequence
from pathlib import Path

from rattlescan.context import ScanContext, ScanOptions
from rattlescan.extractors import run_extractors
from rattlescan.extractors.filesystem import extract_filesystem
from rattlescan.models import ScanReport, Section
from rattlescan.utils import expand_paths


def scan_path(path: str | Path, options: ScanOptions | None = None) -> ScanReport:
    """Scan a single filesystem path and return a complete report."""
    options = options or ScanOptions()
    path = Path(path)
    report = ScanReport(path=str(path.absolute()))
    ctx = ScanContext(options=options)

    try:
        lstat = path.lstat()
    except OSError as exc:
        report.errors.append(str(exc))
        section = Section("Filesystem Metadata", source="filesystem", error=str(exc))
        section.critical("Error", f"Could not access path: {exc}")
        report.add(section)
        return report

    is_regular = stat.S_ISREG(lstat.st_mode)
    is_symlink = stat.S_ISLNK(lstat.st_mode)
    target_regular = False
    if is_symlink:
        try:
            target_regular = stat.S_ISREG(path.stat().st_mode)
        except OSError:
            target_regular = False

    if not is_regular and not (is_symlink and target_regular):
        # Never open directories, FIFOs, sockets or devices: reading could block
        # or have side effects. Filesystem metadata is still reported safely.
        report.add(extract_filesystem(path, ctx))
        note = Section("Content Analysis", source="scanner")
        if is_symlink:
            note.add("Content Analysis", "skipped (broken symlink or symlink to non-regular file)")
        elif stat.S_ISDIR(lstat.st_mode):
            note.add(
                "Content Analysis", "skipped (directory — use --recursive to scan contained files)"
            )
        else:
            note.add("Content Analysis", "skipped (not a regular file: device/FIFO/socket)")
        report.add(note)
        report.size = lstat.st_size
        return report

    try:
        ctx.size = path.stat().st_size
        report.size = ctx.size
    except OSError:
        ctx.size = 0
    run_extractors(path, ctx, report)
    return report


def scan_many(
    paths: Sequence[str | Path],
    options: ScanOptions | None = None,
    *,
    recursive: bool = False,
    follow_symlinks: bool = False,
    on_file: Callable[[Path, int, int], None] | None = None,
) -> tuple[list[ScanReport], list[str]]:
    """Expand and scan multiple paths, returning reports plus input errors."""
    expanded, errors = expand_paths(paths, recursive=recursive, follow_symlinks=follow_symlinks)
    reports: list[ScanReport] = []
    total = len(expanded)
    for index, path in enumerate(expanded):
        if on_file:
            on_file(path, index + 1, total)
        reports.append(scan_path(path, options))
    return reports, errors
