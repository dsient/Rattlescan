"""Environment and capability diagnostics."""

from __future__ import annotations

import importlib
import platform
import shutil
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version

from rattlescan import __version__
from rattlescan.models import Section
from rattlescan.wiper import normalize_method


def _package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def _command_version(command: str, args: list[str]) -> str:
    path = shutil.which(command)
    if not path:
        return "not found"
    try:
        completed = subprocess.run(
            [path, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        output = (completed.stdout or completed.stderr).strip().splitlines()
        first = output[0].strip() if output else f"exit {completed.returncode}"
        return f"{path} - {first[:120]}"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{path} - version check failed: {exc}"


def doctor_section() -> Section:
    section = Section("Rattlescan Environment", source="doctor")
    section.add("Rattlescan Version", __version__)
    section.add("Python", f"{sys.version.split()[0]} ({sys.implementation.name})")
    section.add("Executable", sys.executable)
    section.add("Platform", platform.platform())
    section.add("Machine", platform.machine())
    section.add("Processor", platform.processor() or "unknown")
    section.add("Working Directory", str(__import__("pathlib").Path.cwd()))

    dependencies = [
        ("click", "click"),
        ("rich", "rich"),
        ("rich-click", "rich_click"),
        ("Pillow", "PIL"),
        ("pypdf", "pypdf"),
        ("mutagen", "mutagen"),
        ("olefile", "olefile"),
        ("python-magic", "magic"),
        ("py7zr (optional)", "py7zr"),
        ("rarfile (optional)", "rarfile"),
        ("zstandard (optional)", "zstandard"),
    ]
    for label, module_name in dependencies:
        version_string = _package_version(label.split(" ")[0])
        try:
            importlib.import_module(module_name)
            available = True
        except Exception:
            available = False
        if available:
            section.add(f"Python module: {label}", version_string or "installed")
        elif "optional" in label:
            section.add(f"Python module: {label}", "not installed (optional)")
        else:
            section.warn(f"Python module: {label}", "not installed")

    try:
        import magic

        libmagic_version = getattr(magic, "magic_version", lambda: None)()
        section.add(
            "libmagic",
            f"available (version {libmagic_version})" if libmagic_version else "available",
        )
    except Exception as exc:
        section.warn("libmagic", f"unavailable ({exc}); built-in signature detection will be used")

    externals = {
        "file": _command_version("file", ["--version"]),
        "ffprobe": _command_version("ffprobe", ["-version"]),
        "exiftool": _command_version("exiftool", ["-ver"]),
        "mediainfo": _command_version("mediainfo", ["--Version"]),
        "7z": _command_version("7z", []),
    }
    for name, value in externals.items():
        if value == "not found":
            section.add(
                f"External tool: {name}",
                "not found"
                + (
                    " (optional)"
                    if name != "ffprobe"
                    else " (optional, enables video stream analysis)"
                ),
            )
        else:
            section.add(f"External tool: {name}", value)

    for method in ("random", "zero", "dod", "gutmann"):
        normalize_method(method)
    section.add(
        "Wipe Methods",
        "random, zero, dod (3-pass), gutmann (35-pass), plus --passes N for random/zero",
    )
    section.warn(
        "Wipe Guarantee",
        "Overwrite passes cannot guarantee erasure on SSDs, flash, CoW filesystems (Btrfs/ZFS/APFS), snapshots, backups or journaled filesystems",
        "Use full-disk encryption / secure erase / physical destruction when strong guarantees are required",
    )
    section.add(
        "Suggested Extras",
        "Install `rattlescan[archives]` for 7z/rar listing; install ffprobe for detailed video stream metadata",
    )
    return section
