"""Filesystem-level metadata: stat, permissions, timestamps and xattrs."""

from __future__ import annotations

import grp
import os
import pwd
import stat
from datetime import UTC, datetime
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section
from rattlescan.utils import (
    format_timestamp,
    format_timestamp_ns,
    human_size,
    mode_to_string,
    octal_mode,
)


def _owner_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError, ImportError:
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        return grp.getgrgid(gid).gr_name
    except KeyError, ImportError:
        return str(gid)


def _read_xattrs(path: Path) -> tuple[dict[str, str], str | None]:
    result: dict[str, str] = {}
    try:
        names = os.listxattr(path, follow_symlinks=False)
    except OSError as exc:
        return result, str(exc)
    for name in sorted(names):
        try:
            raw = os.getxattr(path, name, follow_symlinks=False)
        except OSError:
            continue
        if len(raw) <= 512:
            try:
                text = raw.decode("utf-8")
                printable = all(ch.isprintable() or ch in "\t\n\r" for ch in text)
                if printable:
                    result[name] = (
                        text if len(text) <= 300 else text[:300] + f"... ({len(raw)} bytes)"
                    )
                    continue
            except UnicodeDecodeError:
                pass
            result[name] = f"<{len(raw)} bytes: {raw[:48].hex()}{'...' if len(raw) > 48 else ''}>"
        else:
            result[name] = f"<{len(raw)} bytes>"
    return result, None


def extract_filesystem(path: Path, ctx: ScanContext) -> Section:
    section = Section("Filesystem Metadata", source="filesystem")
    try:
        st = path.lstat()
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Could not stat path: {exc}", "critical")
        return section

    abs_path = path.absolute()
    section.add("Path", str(abs_path))
    section.add("Name", path.name)
    if path.is_symlink():
        try:
            target = os.readlink(path)
        except OSError as exc:
            target = f"<unreadable: {exc}>"
        section.add("Type", "Symbolic link", "warning")
        section.add("Symlink Target", target)
        try:
            target_stat = path.stat()
            section.add("Target Exists", "yes")
            section.add(
                "Target Size", f"{target_stat.st_size:,} bytes ({human_size(target_stat.st_size)})"
            )
        except OSError:
            section.add("Target Exists", "no (broken symlink)", "warning")

    mode = st.st_mode
    section.add("Size", f"{st.st_size:,} bytes ({human_size(st.st_size)})")
    if stat.S_ISREG(mode):
        allocated = getattr(st, "st_blocks", 0) * 512
        section.add("Allocated Size", f"{allocated:,} bytes ({human_size(allocated)})")
        if allocated and allocated < st.st_size:
            section.add(
                "Sparse File",
                f"yes ({st.st_size - allocated:,} bytes sparse)",
            )
    section.add("Permissions", f"{octal_mode(mode)} ({mode_to_string(mode)})")
    section.add("Inode", st.st_ino)
    section.add("Device ID", st.st_dev)
    section.add(
        "Hard Links",
        st.st_nlink,
        "warning" if st.st_nlink > 1 and stat.S_ISREG(mode) else "info",
        "Content is shared through multiple directory entries" if st.st_nlink > 1 else None,
    )
    section.add("User", f"{_owner_name(st.st_uid)} (uid {st.st_uid})")
    section.add("Group", f"{_group_name(st.st_gid)} (gid {st.st_gid})")

    if stat.S_ISUID & mode:
        section.critical("Setuid Bit", "set - executes with owner privileges")
    if stat.S_ISGID & mode:
        section.warn("Setgid Bit", "set - executes with group privileges")
    if stat.S_ISVTX & mode:
        section.warn("Sticky Bit", "set")
    if stat.S_IWOTH & mode:
        section.warn("World Writable", "yes - any local user can modify this file")
    if (stat.S_IROTH & mode or stat.S_IWOTH & mode or stat.S_IXOTH & mode) and not stat.S_ISLNK(
        mode
    ):
        section.add("Other Permissions", mode_to_string(mode)[-3:])

    if stat.S_ISREG(mode):
        file_type = "Regular file"
    elif stat.S_ISDIR(mode):
        file_type = "Directory"
    elif stat.S_ISFIFO(mode):
        file_type = "FIFO / named pipe"
    elif stat.S_ISSOCK(mode):
        file_type = "Socket"
    elif stat.S_ISCHR(mode):
        file_type = "Character device"
    elif stat.S_ISBLK(mode):
        file_type = "Block device"
    elif stat.S_ISLNK(mode):
        file_type = "Symbolic link"
    else:
        file_type = "Unknown"
    section.add("Object Type", file_type)

    section.add("Last Modified (mtime)", format_timestamp_ns(st.st_mtime_ns))
    section.add("Last Accessed (atime)", format_timestamp_ns(st.st_atime_ns))
    section.add("Metadata Changed (ctime)", format_timestamp_ns(st.st_ctime_ns))
    if hasattr(st, "st_birthtime"):
        section.add("Birth Time (btime)", format_timestamp(st.st_birthtime))
    else:
        section.add("Birth Time (btime)", "not exposed by this platform's stat()")
    if hasattr(st, "st_birthtime_ns"):
        section.add("Birth Time (ns)", st.st_birthtime_ns)

    now = datetime.now(UTC).timestamp()
    age_days = (now - st.st_mtime) / 86400
    section.add("Age (mtime)", f"{age_days:.2f} days")
    if st.st_mtime > now + 1:
        section.warn(
            "Future Modification Time",
            format_timestamp(st.st_mtime),
            "mtime is in the future; possible clock skew or timestamp manipulation",
        )
    if abs(st.st_mtime - st.st_atime) < 1:
        section.add("Timestamp Note", "atime and mtime are nearly identical")
    if st.st_ctime + 1 < st.st_mtime:
        section.warn(
            "Timestamp Inconsistency",
            "ctime is earlier than mtime",
            "Usually indicates clock changes or manipulated timestamps",
        )

    xattrs, xattr_error = _read_xattrs(path)
    if xattr_error:
        section.add("Extended Attributes", f"unavailable ({xattr_error})")
    elif xattrs:
        section.add("Extended Attributes", f"{len(xattrs)} present")
        for key, value in xattrs.items():
            section.add(f"xattr:{key}", value)
    else:
        section.add("Extended Attributes", "none")
    return section


register("filesystem", extract_filesystem, "stat, permissions, timestamps and extended attributes")
