"""Hardened, Rich-powered interactive shell for rattlescan.

The interactive mode is intentionally opt-in (``rattlescan interactive``) so
scripted invocations stay non-interactive.  It uses Click prompts for input
validation and Rich/rich-click for the menu and rendered reports.  Destructive
operations (in-place stripping and secure wiping) require explicit
confirmation, and terminal output of user-supplied paths is stripped of control
sequences.
"""

from __future__ import annotations

import json
import re
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from rattlescan.carve import carve_file
from rattlescan.cleaners import StripOptions, strip_file
from rattlescan.context import ScanOptions
from rattlescan.diff import diff_reports
from rattlescan.doctor import doctor_section
from rattlescan.editor import SetOptions, set_metadata
from rattlescan.extractors import list_extractors
from rattlescan.formatting import (
    make_console,
    render_carves,
    render_diff,
    render_report,
    render_sections,
    render_summary,
    render_timeline,
    render_wipe_report,
)
from rattlescan.manifest import (
    DEFAULT_ALGORITHMS,
    create_manifest,
    load_manifest,
    verify_manifest,
)
from rattlescan.scanner import scan_many, scan_path
from rattlescan.timeline import collect_timeline
from rattlescan.utils import atomic_write_bytes, parse_timestamp
from rattlescan.wiper import WipeOptions, normalize_method, wipe_path

_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def safe_text(value: Any) -> str:
    """Strip ANSI escapes, C0/C1 controls and bidi overrides from untrusted text."""
    return _ESCAPE_RE.sub("?", str(value))


def _stdin_is_tty() -> bool:
    try:
        return bool(sys.stdin.isatty())
    except Exception:
        return False


class InteractiveApp:
    """Menu-driven interactive front end for the core rattlescan operations."""

    MENU: tuple[tuple[str, str], ...] = (
        ("scan", "Scan / inspect a file or directory"),
        ("strip", "Strip embedded metadata (copy or in-place)"),
        ("edit", "Edit filesystem or embedded metadata"),
        ("compare", "Compare metadata of two files"),
        ("manifest", "Create a hash manifest"),
        ("verify", "Verify a hash manifest"),
        ("timeline", "Build a filesystem timeline"),
        ("carve", "Carve embedded objects by signature"),
        ("wipe", "Securely overwrite and delete (guarded)"),
        ("doctor", "Check environment and capabilities"),
        ("extractors", "List registered extractors"),
        ("target", "Set the active target path"),
        ("help", "Show the menu"),
        ("quit", "Exit interactive mode"),
    )

    def __init__(
        self,
        target: str | Path | None = None,
        *,
        console: Console | None = None,
    ) -> None:
        self.console = console or make_console()
        self.target: Path | None = None
        if target is not None:
            self.target = self._resolve_path(str(target))

    # ------------------------------------------------------------------ input helpers
    def _resolve_path(self, raw: str) -> Path:
        text = raw.strip()
        if len(text) >= 2 and text[0] == text[-1] and text[0] in {'"', "'"}:
            text = text[1:-1]
        path = Path(text).expanduser()
        if not path.is_absolute():
            path = Path.cwd() / path
        return path.resolve(strict=False)

    def _show_path(self, path: Path | str) -> Text:
        return Text(safe_text(path))

    def _prompt_path(
        self,
        label: str,
        *,
        must_exist: bool = True,
        regular_file: bool = False,
        allow_symlink: bool = False,
        allow_directory: bool = True,
        default: Path | None = None,
    ) -> Path | None:
        default = default if default is not None else self.target
        while True:
            kwargs: dict[str, Any] = {"type": str, "show_default": default is not None}
            if default is not None:
                kwargs["default"] = str(default)
            raw = click.prompt(label, **kwargs).strip()
            if not raw:
                return None
            path = self._resolve_path(raw)
            if must_exist and not path.exists() and not path.is_symlink():
                self.console.print(Text(f"Not found: {safe_text(path)}", style="bold red"))
                continue
            if regular_file and not path.is_symlink() and not path.is_file():
                self.console.print(
                    Text(
                        f"Not a regular file: {safe_text(path)}",
                        style="bold red",
                    )
                )
                continue
            if regular_file and path.is_symlink() and not allow_symlink:
                self.console.print(
                    Text(
                        f"Refusing symlink for this operation: {safe_text(path)}",
                        style="bold red",
                    )
                )
                continue
            if not allow_directory and path.is_dir():
                self.console.print(
                    Text(f"Expected a file, got a directory: {safe_text(path)}", style="bold red")
                )
                continue
            return path

    def _prompt_timestamp(self, label: str) -> float | None:
        raw = click.prompt(label, default="", show_default=False).strip()
        if not raw:
            return None
        try:
            return parse_timestamp(raw)
        except ValueError as exc:
            self.console.print(Text(f"Invalid timestamp: {exc}", style="bold red"))
            return None

    def _prompt_assignments(self, label: str) -> dict[str, str]:
        result: dict[str, str] = {}
        self.console.print(Text(f"Enter {label} as KEY=VALUE (blank line when done).", style="dim"))
        while True:
            raw = click.prompt("  value", default="", show_default=False).strip()
            if not raw:
                break
            if "=" not in raw:
                self.console.print(Text("Expected KEY=VALUE.", style="bold red"))
                continue
            key, value = raw.split("=", 1)
            key = key.strip()
            if not key:
                self.console.print(Text("Key cannot be empty.", style="bold red"))
                continue
            result[key] = value
        return result

    @staticmethod
    def _prompt_csv(label: str) -> list[str]:
        raw = click.prompt(label, default="", show_default=False).strip()
        if not raw:
            return []
        return [item.strip() for item in raw.split(",") if item.strip()]

    # ------------------------------------------------------------------ rendering
    def _print_menu(self) -> None:
        table = Table(
            title="Rattlescan Interactive",
            box=None,
            header_style="bold cyan",
            expand=True,
        )
        table.add_column("#", justify="right", width=3)
        table.add_column("Action", style="bold")
        table.add_column("Description")
        for index, (name, description) in enumerate(self.MENU, start=1):
            table.add_row(str(index), name, description)
        self.console.print(table)
        if self.target is not None:
            self.console.print(
                Panel(
                    self._show_path(self.target),
                    title="Active target",
                    border_style="blue",
                    title_align="left",
                )
            )
        else:
            self.console.print(
                Text("No active target selected. Use 'target' or enter a path.", style="dim")
            )

    def _render_scan_results(self, reports: list[Any], errors: list[str]) -> None:
        if len(reports) == 1:
            render_report(reports[0], self.console)
        else:
            render_summary(reports, self.console)
            for report in reports:
                for error in report.errors:
                    self.console.print(
                        Text(f"{safe_text(report.path)}: {safe_text(error)}", style="red")
                    )
        for error in errors:
            self.console.print(Text(f"Error: {safe_text(error)}", style="bold red"))

    # ------------------------------------------------------------------ actions
    def action_scan(self) -> None:
        path = self._prompt_path("Path to scan", allow_directory=True, default=self.target)
        if path is None:
            return
        deep = click.confirm(
            "Deep analysis (strings, indicators, embedded signatures)?", default=False
        )
        strings = 60 if deep else 0
        options = ScanOptions(
            deep=deep,
            strings=strings,
            indicators=deep,
            plugins=True,
            use_external_tools=True,
        )
        if path.is_dir() and not path.is_symlink():
            if not click.confirm("Recurse into this directory?", default=True):
                return
            reports, errors = scan_many([path], options, recursive=True)
        else:
            reports, errors = [scan_path(path, options)], []
        self.target = path
        self._render_scan_results(reports, errors)

    def action_strip(self) -> None:
        path = self._prompt_path(
            "File to strip", regular_file=True, allow_directory=False, default=self.target
        )
        if path is None:
            return
        mode = click.prompt(
            "Mode",
            type=click.Choice(["copy", "output", "in-place"], case_sensitive=False),
            default="copy",
        ).lower()
        keep_icc = click.confirm("Keep ICC colour profile?", default=True)
        keep_orientation = click.confirm("Keep EXIF Orientation (if present)?", default=True)
        strip_embedded = click.confirm("Remove trailing/embedded payloads too?", default=False)
        options = StripOptions(
            keep_icc=keep_icc,
            keep_orientation=keep_orientation,
            strip_embedded=strip_embedded,
        )
        if mode == "in-place":
            if path.is_symlink():
                self.console.print(
                    Text(
                        "Refusing in-place strip on a symlink; use copy mode instead.",
                        style="bold red",
                    )
                )
                return
            if not stat.S_ISREG(path.lstat().st_mode):
                self.console.print(
                    Text("Refusing in-place strip on a non-regular file.", style="bold red")
                )
                return
            self.console.print(
                Panel(
                    Text.assemble(
                        "This permanently modifies:\n",
                        self._show_path(path),
                        "\n\nMetadata removal cannot be undone.",
                    ),
                    title="In-place strip confirmation",
                    border_style="red",
                    title_align="left",
                )
            )
            if not click.confirm("Proceed with in-place metadata stripping?", default=False):
                self.console.print(Text("Cancelled.", style="dim"))
                return
            dst = path
        else:
            default_dst = path.with_name(f"{path.stem}.cleaned{path.suffix}")
            raw_dst = click.prompt(
                "Destination path",
                type=str,
                default=str(default_dst),
            ).strip()
            if not raw_dst:
                return
            dst = self._resolve_path(raw_dst)
            if (
                dst.exists()
                and dst != path
                and not click.confirm(
                    f"Destination exists ({safe_text(dst)}); overwrite?", default=False
                )
            ):
                self.console.print(Text("Cancelled.", style="dim"))
                return
        result = strip_file(path, dst, options)
        if result.success:
            self.console.print(
                Text(
                    f"OK: {safe_text(path)} → {safe_text(dst)} - {result.message}",
                    style="green",
                )
            )
            if result.method:
                self.console.print(Text(f"Method: {result.method}", style="dim"))
            for detail in result.details:
                self.console.print(Text(f"  • {safe_text(detail)}", style="dim"))
        else:
            self.console.print(Text(f"FAILED: {safe_text(result.message)}", style="bold red"))

    def action_edit(self) -> None:
        path = self._prompt_path(
            "File to edit",
            regular_file=True,
            allow_directory=False,
            allow_symlink=False,
            default=self.target,
        )
        if path is None:
            return
        kind = click.prompt(
            "Edit",
            type=click.Choice(["filesystem", "tags", "exif"], case_sensitive=False),
            default="filesystem",
        ).lower()
        options = SetOptions()
        if kind == "filesystem":
            mtime = self._prompt_timestamp("mtime (@unix or ISO-8601, blank to keep)")
            atime = self._prompt_timestamp("atime (@unix or ISO-8601, blank to keep)")
            chmod_raw = click.prompt(
                "chmod octal (e.g. 0644, blank to keep)", default="", show_default=False
            ).strip()
            chmod: int | None = None
            if chmod_raw:
                try:
                    chmod = int(chmod_raw, 8)
                    if not 0 <= chmod <= 0o7777:
                        raise ValueError
                except ValueError:
                    self.console.print(
                        Text("Invalid octal mode; expected 0000-7777.", style="bold red")
                    )
                    return
            xattrs = self._prompt_assignments("xattr")
            remove_xattrs = self._prompt_csv("xattrs to remove (comma-separated, blank none)")
            options = SetOptions(
                mtime=mtime,
                atime=atime,
                chmod=chmod,
                xattrs=xattrs,
                remove_xattrs=remove_xattrs,
            )
        elif kind == "tags":
            tags = self._prompt_assignments("tag")
            remove_tags = self._prompt_csv("tags to remove (comma-separated, blank none)")
            options = SetOptions(tags=tags, remove_tags=remove_tags)
        else:
            exif = self._prompt_assignments("EXIF tag")
            remove_exif = self._prompt_csv("EXIF tags to remove (comma-separated, blank none)")
            gps_raw = click.prompt(
                "GPS LAT,LON in decimal degrees (blank to keep)", default="", show_default=False
            ).strip()
            gps: tuple[float, float] | None = None
            if gps_raw:
                parts = [
                    part.strip() for part in gps_raw.replace(" ", ",").split(",") if part.strip()
                ]
                try:
                    if len(parts) != 2:
                        raise ValueError
                    gps = (float(parts[0]), float(parts[1]))
                    if not (-90 <= gps[0] <= 90 and -180 <= gps[1] <= 180):
                        raise ValueError
                except ValueError:
                    self.console.print(
                        Text("GPS must be LAT,LON in decimal degrees.", style="bold red")
                    )
                    return
            options = SetOptions(exif=exif, remove_exif=remove_exif, gps=gps)
        if not options.has_filesystem_changes and not options.has_embedded_changes:
            self.console.print(Text("Nothing to change.", style="dim"))
            return
        changes = set_metadata(path, options)
        self.console.print(Text(f"Updated {safe_text(path)}", style="green"))
        for change in changes:
            self.console.print(Text(f"  • {safe_text(change)}", style="dim"))

    def action_compare(self) -> None:
        left = self._prompt_path(
            "Left file", regular_file=True, allow_directory=False, default=self.target
        )
        if left is None:
            return
        right = self._prompt_path("Right file", regular_file=True, allow_directory=False)
        if right is None:
            return
        deep = click.confirm("Deep analysis?", default=False)
        options = ScanOptions(deep=deep, strings=60 if deep else 0, indicators=deep)
        left_report = scan_path(left, options)
        right_report = scan_path(right, options)
        diffs = diff_reports(left_report, right_report)
        render_diff(safe_text(left), safe_text(right), diffs, self.console)
        for error in [*left_report.errors, *right_report.errors]:
            self.console.print(Text(f"Error: {safe_text(error)}", style="bold red"))

    def action_manifest(self) -> None:
        path = self._prompt_path("File or directory", allow_directory=True, default=self.target)
        if path is None:
            return
        recursive = False
        if path.is_dir():
            recursive = click.confirm("Recurse into directory?", default=True)
        raw_algorithms = click.prompt(
            "Algorithms (comma-separated)", default=",".join(DEFAULT_ALGORITHMS)
        )
        algorithms = tuple(item.strip() for item in raw_algorithms.split(",") if item.strip())
        if not algorithms:
            self.console.print(Text("At least one algorithm is required.", style="bold red"))
            return
        raw_output = click.prompt("Manifest output path", default="manifest.json")
        output = self._resolve_path(raw_output)
        if output.exists() and not click.confirm(
            f"Overwrite existing manifest ({safe_text(output)})?", default=False
        ):
            self.console.print(Text("Cancelled.", style="dim"))
            return
        manifest, errors = create_manifest(
            [path], algorithms=algorithms, recursive=recursive, base_dir=Path.cwd()
        )
        if errors:
            for error in errors:
                self.console.print(Text(f"Error: {safe_text(error)}", style="bold red"))
        try:
            atomic_write_bytes(
                output,
                json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8") + b"\n",
                mode=0o644,
            )
        except OSError as exc:
            self.console.print(
                Text(f"Could not write manifest: {safe_text(exc)}", style="bold red")
            )
            return
        self.console.print(
            Text(
                f"Manifest written: {safe_text(output)} ({len(manifest['entries'])} entries)",
                style="green",
            )
        )

    def action_verify(self) -> None:
        manifest_path = self._prompt_path(
            "Manifest file", regular_file=True, allow_symlink=True, allow_directory=False
        )
        if manifest_path is None:
            return
        raw_base = click.prompt(
            "Base directory override (blank for manifest default)", default=""
        ).strip()
        base = self._resolve_path(raw_base) if raw_base else None
        try:
            manifest = load_manifest(manifest_path)
            result = verify_manifest(
                manifest, manifest_dir=manifest_path.parent, base_override=base
            )
        except Exception as exc:
            self.console.print(Text(f"Verification failed: {safe_text(exc)}", style="bold red"))
            return
        summary = (
            f"Checked {result.checked} file(s): {'OK' if result.ok else 'FAILED'} - "
            f"{len(result.modified)} modified, {len(result.missing)} missing, "
            f"{len(result.errors)} error(s), {len(result.mtime_changed)} mtime-only change(s)"
        )
        self.console.print(Text(summary, style="green" if result.ok else "bold red"))
        for item in result.modified:
            self.console.print(Text(f"  modified: {safe_text(item)}", style="yellow"))
        for item in result.missing:
            self.console.print(Text(f"  missing: {safe_text(item)}", style="red"))
        for item in result.mtime_changed:
            self.console.print(Text(f"  mtime changed: {safe_text(item)}", style="yellow"))
        for item in result.errors:
            self.console.print(Text(f"  error: {safe_text(item)}", style="red"))

    def action_timeline(self) -> None:
        path = self._prompt_path("Path", allow_directory=True, default=self.target)
        if path is None:
            return
        since_raw = click.prompt("Since (@unix or ISO-8601, blank none)", default="").strip()
        until_raw = click.prompt("Until (@unix or ISO-8601, blank none)", default="").strip()
        try:
            since = parse_timestamp(since_raw) if since_raw else None
            until = parse_timestamp(until_raw) if until_raw else None
        except ValueError as exc:
            self.console.print(Text(f"Invalid timestamp: {safe_text(exc)}", style="bold red"))
            return
        if since is not None and until is not None and since > until:
            self.console.print(Text("Since must not be later than until.", style="bold red"))
            return
        events, errors = collect_timeline([path], since=since, until=until)
        limit = 200
        render_timeline(events[:limit], self.console)
        if len(events) > limit:
            self.console.print(
                Text(f"Showing first {limit} of {len(events)} events.", style="yellow")
            )
        for error in errors:
            self.console.print(Text(f"Error: {safe_text(error)}", style="bold red"))

    def action_carve(self) -> None:
        path = self._prompt_path(
            "File to carve", regular_file=True, allow_symlink=True, allow_directory=False
        )
        if path is None:
            return
        dry_run = click.confirm("Dry run only?", default=True)
        output_dir: Path | None = None
        if not dry_run:
            raw_out = click.prompt("Output directory", default="carved")
            output_dir = self._resolve_path(raw_out)
            if output_dir.exists() and not click.confirm(
                f"Output directory exists ({safe_text(output_dir)}); write carved files there?",
                default=False,
            ):
                self.console.print(Text("Cancelled.", style="dim"))
                return
        items, errors = carve_file(path, output_dir, dry_run=dry_run)
        render_carves(items, self.console)
        for error in errors:
            self.console.print(Text(f"Warning: {safe_text(error)}", style="yellow"))

    def action_wipe(self) -> None:
        path = self._prompt_path("Path to wipe", allow_directory=True, default=self.target)
        if path is None:
            return
        method = click.prompt(
            "Method",
            type=click.Choice(["random", "zero", "dod", "gutmann"], case_sensitive=False),
            default="random",
        ).lower()
        method = normalize_method(method)
        passes: int | None = None
        if method in {"random", "zero"}:
            raw_passes = click.prompt("Passes", default="1").strip()
            try:
                passes = int(raw_passes)
                if passes < 1:
                    raise ValueError
            except ValueError:
                self.console.print(Text("Passes must be a positive integer.", style="bold red"))
                return
        recursive = False
        if path.is_dir() and not path.is_symlink():
            recursive = click.confirm("Recursively wipe directory contents?", default=False)
        verify = click.confirm("Verify final pass by reading back?", default=True)
        self.console.print(
            Panel(
                Text(
                    "Overwrite wiping cannot guarantee erasure on SSDs, NVMe, flash, "
                    "CoW filesystems (Btrfs/ZFS/APFS), snapshots, backups or journaled storage. "
                    "Use full-disk encryption/key destruction or secure-erase hardware commands "
                    "when strong guarantees are required."
                ),
                title="Storage caveat",
                border_style="yellow",
                title_align="left",
            )
        )
        base_options = WipeOptions(
            method=method,
            passes=passes,
            verify=verify,
            shuffle_name=True,
            recursive=recursive,
            dry_run=True,
            force=False,
        )
        preview = wipe_path(path, base_options)
        render_wipe_report(preview, self.console)
        if preview.errors:
            return
        if click.confirm("Dry-run only (do not delete)?", default=True):
            return
        self.console.print(
            Panel(
                self._show_path(path),
                title="PERMANENT WIPE TARGET",
                border_style="bold red",
                title_align="left",
            )
        )
        if not click.confirm("Permanently overwrite and delete this path?", default=False):
            self.console.print(Text("Cancelled.", style="dim"))
            return
        confirmation = click.prompt(
            "Type WIPE (all caps) to confirm", default="", show_default=False
        ).strip()
        if confirmation != "WIPE":
            self.console.print(Text("Confirmation did not match; aborted.", style="bold red"))
            return
        actual_options = WipeOptions(
            method=method,
            passes=passes,
            verify=verify,
            shuffle_name=True,
            recursive=recursive,
            dry_run=False,
            force=False,
        )
        report = wipe_path(path, actual_options)
        render_wipe_report(report, self.console)
        if self.target == path:
            self.target = None

    def action_doctor(self) -> None:
        render_sections([doctor_section()], self.console)

    def action_extractors(self) -> None:
        specs = list_extractors(include_plugins=True)
        table = Table(
            title="Registered Extractors",
            box=None,
            header_style="bold cyan",
            expand=True,
        )
        table.add_column("Name", style="bold cyan")
        table.add_column("Kind")
        table.add_column("Description", overflow="fold")
        for spec in specs:
            table.add_row(spec.name, "plugin" if spec.plugin else "built-in", spec.description)
        self.console.print(table)

    def action_target(self) -> None:
        path = self._prompt_path("New active target path", allow_directory=True)
        if path is None:
            return
        self.target = path
        self.console.print(Text(f"Active target: {safe_text(path)}", style="green"))

    def _resolve_action(self, raw: str) -> str | None:
        choice = raw.strip().lower()
        if not choice:
            return None
        if choice.isdigit():
            index = int(choice)
            if 1 <= index <= len(self.MENU):
                return self.MENU[index - 1][0]
            return None
        names = {name for name, _ in self.MENU}
        return choice if choice in names else None

    def run(self) -> int:
        self.console.print(
            Panel(
                "Metadata scanner, analyzer, sanitizer, editor and secure wiper.\n"
                "Choose an action by name or number. All destructive actions require confirmation.",
                title="Rattlescan Interactive",
                border_style="cyan",
                title_align="left",
            )
        )
        if self.target is None:
            try:
                raw = click.prompt(
                    "Initial path (optional, blank to skip)",
                    default="",
                    show_default=False,
                ).strip()
            except click.Abort:
                return 130
            if raw:
                self.target = self._resolve_path(raw)
        self._print_menu()
        dispatch: dict[str, Callable[[], None]] = {
            "scan": self.action_scan,
            "strip": self.action_strip,
            "edit": self.action_edit,
            "compare": self.action_compare,
            "manifest": self.action_manifest,
            "verify": self.action_verify,
            "timeline": self.action_timeline,
            "carve": self.action_carve,
            "wipe": self.action_wipe,
            "doctor": self.action_doctor,
            "extractors": self.action_extractors,
            "target": self.action_target,
            "help": self._print_menu,
        }
        while True:
            try:
                raw = click.prompt("Action", default="help", show_default=False)
            except click.Abort:
                self.console.print(Text("\nExiting.", style="dim"))
                return 0
            except EOFError:
                return 0
            action = self._resolve_action(raw)
            if action is None:
                if raw.strip().lower() in {"q", "exit"}:
                    action = "quit"
                else:
                    self.console.print(
                        Text(
                            "Unknown action; enter a name or number from the menu.", style="yellow"
                        )
                    )
                    continue
            if action == "quit":
                self.console.print(Text("Goodbye.", style="dim"))
                return 0
            try:
                dispatch[action]()
            except click.Abort:
                self.console.print(Text("Cancelled.", style="dim"))
            except Exception as exc:  # keep the shell alive after isolated errors
                self.console.print(
                    Text(f"Error: {type(exc).__name__}: {safe_text(exc)}", style="bold red")
                )


def run_interactive(
    target: str | Path | None = None,
    *,
    no_color: bool = False,
    console: Console | None = None,
) -> int:
    """Launch the interactive shell (requires a TTY on stdin)."""
    output_console = console or make_console(no_color=no_color)
    if console is None and not _stdin_is_tty():
        error_console = make_console(no_color=no_color, stderr=True)
        error_console.print(
            "[bold red]Error:[/bold red] interactive mode requires a terminal (TTY). "
            "Use the non-interactive subcommands for scripts and pipelines."
        )
        return 2
    app = InteractiveApp(target, console=output_console)
    return app.run()
