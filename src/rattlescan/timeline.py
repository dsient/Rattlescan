"""Filesystem timeline collection (MACB timestamps)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from rattlescan.utils import iter_walk_files


@dataclass(slots=True)
class TimelineEvent:
    timestamp: float
    kind: str
    path: str
    size: int
    timestamp_ns: int = 0


def collect_timeline(
    roots: list[Path],
    *,
    since: float | None = None,
    until: float | None = None,
) -> tuple[list[TimelineEvent], list[str]]:
    events: list[TimelineEvent] = []
    errors: list[str] = []
    seen: set[Path] = set()
    for root in roots:
        root = Path(root).expanduser()
        if not root.exists() and not root.is_symlink():
            errors.append(f"not found: {root}")
            continue
        for path in iter_walk_files(root, recursive=True):
            try:
                absolute = path.absolute()
                if absolute in seen:
                    continue
                seen.add(absolute)
                st = path.lstat()
            except OSError as exc:
                errors.append(f"{path}: {exc}")
                continue
            entries = [
                ("mtime", st.st_mtime, st.st_mtime_ns),
                ("atime", st.st_atime, st.st_atime_ns),
                ("ctime", st.st_ctime, st.st_ctime_ns),
            ]
            if hasattr(st, "st_birthtime"):
                entries.append(("btime", st.st_birthtime, getattr(st, "st_birthtime_ns", 0)))
            for kind, timestamp, timestamp_ns in entries:
                if since is not None and timestamp < since:
                    continue
                if until is not None and timestamp > until:
                    continue
                events.append(
                    TimelineEvent(timestamp, kind, str(absolute), st.st_size, timestamp_ns)
                )
    events.sort(key=lambda event: event.timestamp)
    return events, errors


def event_to_dict(event: TimelineEvent) -> dict[str, object]:
    return {
        "timestamp": datetime.fromtimestamp(event.timestamp, UTC).isoformat(
            timespec="milliseconds"
        ),
        "unix": event.timestamp,
        "kind": event.kind,
        "path": event.path,
        "size": event.size,
    }
