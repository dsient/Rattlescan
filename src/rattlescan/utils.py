"""Small shared helpers."""

from __future__ import annotations

import math
import os
import stat
import tempfile
from collections.abc import Iterable, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path

CHUNK_SIZE = 1024 * 1024


def human_size(size: int | float) -> str:
    """Return a human readable binary size, e.g. ``1.50 MiB``."""
    value = float(size)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"):
        if abs(value) < 1024.0 or unit == "EiB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.2f} {unit}"
        value /= 1024.0
    return f"{value:.2f} EiB"


def format_timestamp(timestamp: float | int) -> str:
    """Format a POSIX timestamp in UTC with millisecond precision."""
    dt = datetime.fromtimestamp(timestamp, UTC)
    return (
        f"{dt.strftime('%Y-%m-%d %H:%M:%S')}.{dt.microsecond // 1000:03d}Z (unix {timestamp:.3f})"
    )


def format_timestamp_ns(timestamp_ns: int) -> str:
    return format_timestamp(timestamp_ns / 1_000_000_000)


def parse_timestamp(value: str) -> float:
    """Parse ``@unix`` or an ISO-8601 timestamp into a POSIX timestamp."""
    text = value.strip()
    if not text:
        raise ValueError("empty timestamp")
    if text.startswith("@"):
        try:
            numeric = float(text[1:])
        except ValueError:
            raise ValueError(f"unrecognized timestamp: {value!r}") from None
        if not math.isfinite(numeric):
            raise ValueError(f"timestamp must be finite: {value!r}")
        return numeric
    candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%Y-%m-%dT%H:%M:%S"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"unrecognized timestamp: {value!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    try:
        result = dt.timestamp()
    except (OverflowError, OSError, ValueError) as exc:
        raise ValueError(f"timestamp out of range: {value!r}") from exc
    if not math.isfinite(result):
        raise ValueError(f"timestamp must be finite: {value!r}")
    return result


def mode_to_string(mode: int) -> str:
    """Convert a stat mode into an ``ls -l`` style permission string."""
    chars: list[str] = []
    if stat.S_ISDIR(mode):
        chars.append("d")
    elif stat.S_ISLNK(mode):
        chars.append("l")
    elif stat.S_ISCHR(mode):
        chars.append("c")
    elif stat.S_ISBLK(mode):
        chars.append("b")
    elif stat.S_ISFIFO(mode):
        chars.append("p")
    elif stat.S_ISSOCK(mode):
        chars.append("s")
    else:
        chars.append("-")

    triples = (
        (stat.S_IRUSR, stat.S_IWUSR, stat.S_IXUSR, "s", "S"),
        (stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP, "s", "S"),
        (stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH, "t", "T"),
    )
    exec_bits = (stat.S_ISUID, stat.S_ISGID, stat.S_ISVTX)
    for index, (read_bit, write_bit, exec_bit, set_exec, set_noexec) in enumerate(triples):
        chars.append("r" if mode & read_bit else "-")
        chars.append("w" if mode & write_bit else "-")
        special = exec_bits[index]
        if mode & special:
            chars.append(set_exec if mode & exec_bit else set_noexec)
        else:
            chars.append("x" if mode & exec_bit else "-")
    return "".join(chars)


def octal_mode(mode: int) -> str:
    return f"{stat.S_IMODE(mode):04o}"


def read_head(path: Path, size: int = 4096) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def iter_chunks(path: Path, chunk_size: int = CHUNK_SIZE, limit: int = 0) -> Iterator[bytes]:
    """Yield chunks from ``path``; ``limit`` caps the number of bytes read."""
    remaining = limit
    with path.open("rb") as handle:
        while True:
            if limit and remaining <= 0:
                return
            size = chunk_size if not limit else min(chunk_size, remaining)
            data = handle.read(size)
            if not data:
                return
            if limit:
                remaining -= len(data)
            yield data


def is_probably_text(data: bytes) -> bool:
    """Cheap text/binary heuristic used as a fallback when magic is unavailable."""
    if not data:
        return True
    if b"\x00" in data:
        # UTF-16 text contains NULs; accept only when it looks like UTF-16 BOM text.
        return bool(data.startswith((b"\xff\xfe", b"\xfe\xff")))
    control = sum(1 for byte in data if byte < 9 or 13 < byte < 32)
    return control / len(data) < 0.05


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Write ``data`` atomically to ``path`` via a temporary file in the same directory."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp_path, stat.S_IMODE(mode))
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_copy(src: Path, dst: Path, *, preserve_mode: bool = True) -> None:
    """Copy file contents to ``dst`` atomically, preserving permission bits only."""
    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    src_mode = stat.S_IMODE(src.stat().st_mode) if preserve_mode else None
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dst.name}.", suffix=".tmp", dir=dst.parent)
    tmp_path = Path(tmp_name)
    try:
        with src.open("rb") as source, os.fdopen(fd, "wb") as target:
            while chunk := source.read(CHUNK_SIZE):
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if src_mode is not None:
            os.chmod(tmp_path, src_mode)
        os.replace(tmp_path, dst)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def expand_paths(
    paths: Sequence[str | Path],
    *,
    recursive: bool = False,
    follow_symlinks: bool = False,
) -> tuple[list[Path], list[str]]:
    """Expand files/directories into a sorted list of paths plus error strings."""
    results: list[Path] = []
    errors: list[str] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists() and not path.is_symlink():
            errors.append(f"not found: {raw}")
            continue
        if path.is_dir() and not path.is_symlink():
            if not recursive:
                errors.append(f"is a directory (use --recursive): {raw}")
                continue
            for root, dirs, files in os.walk(path, followlinks=follow_symlinks):
                dirs.sort()
                files.sort()
                root_path = Path(root)
                for name in dirs:
                    candidate = root_path / name
                    if candidate.is_symlink() and not follow_symlinks:
                        results.append(candidate)
                # (symlinked directories are included once above; os.walk does not descend
                # into them when followlinks is false)
                results.extend(root_path / name for name in files)
        else:
            results.append(path)
    # De-duplicate while preserving order.
    seen: set[str] = set()
    unique: list[Path] = []
    for path in results:
        key = os.fspath(path.absolute())
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique, errors


def iter_walk_files(
    root: Path,
    *,
    recursive: bool = True,
) -> Iterable[Path]:
    """Yield files under ``root`` without following directory symlinks."""
    root = Path(root)
    if root.is_file() or root.is_symlink():
        yield root
        return
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        files.sort()
        base = Path(current)
        yield from (base / name for name in files)
