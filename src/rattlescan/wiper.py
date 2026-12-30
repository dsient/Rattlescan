"""Secure file/directory wiping with streaming overwrite passes."""

from __future__ import annotations

import contextlib
import hashlib
import os
import secrets
import stat
from dataclasses import dataclass, field
from pathlib import Path

CHUNK = 1024 * 1024

METHOD_ALIASES = {
    "random": "random",
    "zero": "zero",
    "zeros": "zero",
    "dod": "dod",
    "dod5220": "dod",
    "dod-5220-22-m": "dod",
    "gutmann": "gutmann",
}


GUTMANN_TRIPS = (
    (0x92, 0x49, 0x24),
    (0x49, 0x24, 0x92),
    (0x24, 0x92, 0x49),
)
GUTMANN_TRIPS_TAIL = (
    (0x6D, 0xB6, 0xDB),
    (0xB6, 0xDB, 0x6D),
    (0xDB, 0x6D, 0xB6),
)


def _gutmann_patterns() -> list[bytes | None]:
    """Return the canonical 35-pass Gutmann sequence (4 random + 27 fixed + 4 random)."""
    fixed: list[bytes | None] = [
        bytes([0x55]) * 3,
        bytes([0xAA]) * 3,
        *(bytes(trip) for trip in GUTMANN_TRIPS),
        *(bytes([value]) * 3 for value in range(0x00, 0x100, 0x11)),
        *(bytes(trip) for trip in GUTMANN_TRIPS),
        *(bytes(trip) for trip in GUTMANN_TRIPS_TAIL),
    ]
    return [None] * 4 + fixed + [None] * 4


def _pattern_passes(method: str, passes: int | None) -> tuple[list[bytes | None], str]:
    if passes is not None:
        if isinstance(passes, bool) or passes < 1:
            raise ValueError("number of wipe passes must be a positive integer")
        if method not in {"random", "zero"}:
            raise ValueError(
                f"--passes only applies to the random and zero methods, not {method!r}"
            )
    if method in {"random", "zero"}:
        count = passes if passes is not None else 1
        pattern = None if method == "random" else b"\x00"
        return [
            pattern
        ] * count, f"{count} pass(es) of {'random' if method == 'random' else 'zeros'}"
    if method == "dod":
        return [b"\x00", b"\xff", None], "DoD 5220.22-M-style 3-pass (0x00, 0xFF, random)"
    if method == "gutmann":
        return _gutmann_patterns(), "Gutmann 35-pass"
    raise ValueError(f"unknown wipe method: {method}")


def normalize_method(method: str) -> str:
    key = method.strip().lower()
    if key not in METHOD_ALIASES:
        raise ValueError(f"unknown wipe method {method!r} (choose random, zero, dod, gutmann)")
    return METHOD_ALIASES[key]


def _chunk_for_pattern(pattern: bytes | None, size: int, offset: int) -> bytes:
    if pattern is None:
        return os.urandom(size)
    repeats, remainder = divmod(size, len(pattern))
    data = (pattern * repeats) + pattern[:remainder]
    if len(pattern) == 1 or offset % len(pattern) == 0:
        return data
    shift = offset % len(pattern)
    rotated = pattern[shift:] + pattern[:shift]
    repeats, remainder = divmod(size, len(rotated))
    return (rotated * repeats) + rotated[:remainder]


@dataclass(slots=True)
class WipeOptions:
    method: str = "random"
    passes: int | None = None
    verify: bool = False
    shuffle_name: bool = True
    recursive: bool = False
    dry_run: bool = False
    force: bool = False


@dataclass(slots=True)
class WipeOutcome:
    path: str
    size: int
    passes: int
    method: str
    verified: bool = False
    removed: bool = False
    renamed_to: str | None = None
    error: str | None = None
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class WipeReport:
    outcomes: list[WipeOutcome] = field(default_factory=list)
    dirs_removed: int = 0
    bytes_wiped: int = 0
    errors: list[str] = field(default_factory=list)
    dry_run: bool = False
    method: str = ""
    passes: int = 0


def _fsync_directory(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _wipe_regular_file(
    path: Path, patterns: list[bytes | None], options: WipeOptions
) -> WipeOutcome:
    original_path = path
    st = path.lstat()
    size = st.st_size
    notes: list[str] = []
    if st.st_nlink > 1:
        notes.append(
            f"file had {st.st_nlink} hard links; overwriting the inode also affects the other links"
        )
    fd = os.open(path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
    verified = False
    try:
        for index, pattern in enumerate(patterns):
            os.lseek(fd, 0, os.SEEK_SET)
            offset = 0
            digest = (
                hashlib.sha256()
                if (options.verify and index == len(patterns) - 1 and pattern is None)
                else None
            )
            while offset < size:
                chunk_size = min(CHUNK, size - offset)
                data = _chunk_for_pattern(pattern, chunk_size, offset)
                if digest is not None:
                    digest.update(data)
                written = 0
                while written < len(data):
                    written += os.write(fd, data[written:])
                offset += chunk_size
            os.fsync(fd)
            if options.verify and index == len(patterns) - 1:
                os.lseek(fd, 0, os.SEEK_SET)
                remaining = size
                check_hash = hashlib.sha256() if pattern is None else None
                mismatch = False
                while remaining > 0:
                    chunk_size = min(CHUNK, remaining)
                    data = os.read(fd, chunk_size)
                    if not data:
                        mismatch = True
                        break
                    if check_hash is not None:
                        check_hash.update(data)
                    else:
                        expected = _chunk_for_pattern(pattern, len(data), size - remaining)
                        if data != expected:
                            mismatch = True
                            break
                    remaining -= len(data)
                if (
                    check_hash is not None
                    and digest is not None
                    and check_hash.digest() != digest.digest()
                ):
                    mismatch = True
                if mismatch:
                    return WipeOutcome(
                        path=str(original_path),
                        size=size,
                        passes=len(patterns),
                        method=options.method,
                        verified=False,
                        removed=False,
                        error="verification failed after final overwrite pass",
                        notes=notes,
                    )
                verified = True
        os.ftruncate(fd, 0)
        os.fsync(fd)
    finally:
        os.close(fd)

    renamed_to = None
    if options.shuffle_name:
        for _ in range(5):
            candidate = path.parent / (".wiped-" + secrets.token_hex(8))
            try:
                os.rename(path, candidate)
                renamed_to = str(candidate)
                path = candidate
                break
            except FileExistsError:
                continue
            except OSError:
                break
    with contextlib.suppress(FileNotFoundError):
        path.unlink()
    _fsync_directory(path.parent)
    return WipeOutcome(
        path=str(original_path),
        size=size,
        passes=len(patterns),
        method=options.method,
        verified=verified,
        removed=True,
        renamed_to=renamed_to,
        notes=notes,
    )


def _collect_tree(root: Path) -> tuple[list[Path], list[Path]]:
    files: list[Path] = []
    dirs: list[Path] = []

    def walk(directory: Path) -> None:
        try:
            entries = list(os.scandir(directory))
        except OSError:
            return
        for entry in entries:
            entry_path = Path(entry.path)
            try:
                if entry.is_symlink():
                    files.append(entry_path)
                elif entry.is_dir(follow_symlinks=False):
                    walk(entry_path)
                    dirs.append(entry_path)
                else:
                    files.append(entry_path)
            except OSError:
                continue

    walk(root)
    dirs.append(root)
    return files, dirs


def wipe_path(
    path: str | Path, options: WipeOptions | None = None, *, cwd: Path | None = None
) -> WipeReport:
    options = options or WipeOptions()
    path = Path(path)
    cwd = (cwd or Path.cwd()).resolve()
    report = WipeReport(dry_run=options.dry_run)
    if not path.exists() and not path.is_symlink():
        report.errors.append(f"not found: {path}")
        return report
    method = normalize_method(options.method)
    patterns, label = _pattern_passes(method, options.passes)
    options = WipeOptions(
        method=method,
        passes=len(patterns),
        verify=options.verify,
        shuffle_name=options.shuffle_name,
        recursive=options.recursive,
        dry_run=options.dry_run,
        force=options.force,
    )
    report.method = label
    report.passes = len(patterns)

    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path.absolute()
    if resolved == Path("/"):
        report.errors.append("refusing to wipe filesystem root")
        return report

    st = path.lstat()
    if stat.S_ISLNK(st.st_mode):
        if options.dry_run:
            report.outcomes.append(
                WipeOutcome(
                    str(path),
                    0,
                    0,
                    options.method,
                    notes=["symlink: target is never followed or overwritten"],
                )
            )
            return report
        try:
            path.unlink()
            report.outcomes.append(
                WipeOutcome(
                    str(path),
                    0,
                    0,
                    options.method,
                    removed=True,
                    notes=["symlink removed; target untouched"],
                )
            )
        except OSError as exc:
            report.errors.append(f"{path}: {exc}")
        return report

    if stat.S_ISDIR(st.st_mode):
        if not options.recursive:
            report.errors.append(f"{path}: is a directory (use --recursive)")
            return report
        if not options.force and (cwd == resolved or resolved in cwd.parents):
            report.errors.append(
                f"{path}: refusing to wipe current working directory or its ancestor (use --force to override)"
            )
            return report
        files, dirs = _collect_tree(path)
        if options.dry_run:
            for file_path in files:
                try:
                    file_st = file_path.lstat()
                    size = file_st.st_size if stat.S_ISREG(file_st.st_mode) else 0
                    report.outcomes.append(
                        WipeOutcome(
                            str(file_path), size, len(patterns), options.method, notes=["dry run"]
                        )
                    )
                    report.bytes_wiped += size
                except OSError as exc:
                    report.errors.append(f"{file_path}: {exc}")
            report.dirs_removed = len(dirs)
            return report
        for file_path in files:
            outcome = wipe_path(file_path, options, cwd=cwd)
            report.outcomes.extend(outcome.outcomes)
            report.errors.extend(outcome.errors)
            report.bytes_wiped += sum(o.size for o in outcome.outcomes if o.removed)
        for directory in dirs:
            try:
                directory.rmdir()
                report.dirs_removed += 1
            except OSError as exc:
                report.errors.append(f"{directory}: could not remove directory: {exc}")
        return report

    if not stat.S_ISREG(st.st_mode):
        report.errors.append(f"{path}: refusing to wipe non-regular file (device/FIFO/socket)")
        return report
    if options.dry_run:
        report.outcomes.append(
            WipeOutcome(str(path), st.st_size, len(patterns), options.method, notes=["dry run"])
        )
        report.bytes_wiped += st.st_size
        return report

    try:
        outcome = _wipe_regular_file(path, patterns, options)
    except OSError as exc:
        report.errors.append(f"{path}: {exc}")
        return report
    report.outcomes.append(outcome)
    if outcome.error:
        report.errors.append(f"{path}: {outcome.error}")
    else:
        report.bytes_wiped += outcome.size
    return report
