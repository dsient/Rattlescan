"""Command-line interface for rattlescan."""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import json
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import click
from rich.console import Console
from rich.prompt import Confirm
from rich_click import RichCommand, RichGroup

from rattlescan import __version__
from rattlescan.carve import carve_file
from rattlescan.cleaners import StripOptions, strip_file
from rattlescan.context import ScanOptions
from rattlescan.diff import diff_reports, diff_to_dict
from rattlescan.doctor import doctor_section
from rattlescan.editor import SetOptions, set_metadata
from rattlescan.extractors import list_extractors
from rattlescan.extractors.hashes import normalize_algorithm
from rattlescan.formatting import (
    make_console,
    render_carves,
    render_diff,
    render_report,
    render_sections,
    render_summary,
    render_timeline,
    render_wipe_report,
    reports_csv,
    reports_markdown,
)
from rattlescan.manifest import (
    DEFAULT_ALGORITHMS,
    create_manifest,
    load_manifest,
    manifest_to_sha256sum,
    verify_manifest,
)
from rattlescan.scanner import scan_many, scan_path
from rattlescan.timeline import collect_timeline, event_to_dict
from rattlescan.utils import expand_paths, parse_timestamp
from rattlescan.wiper import WipeOptions, normalize_method, wipe_path

SUBCOMMANDS = {
    "interactive",
    "scan",
    "strip",
    "set",
    "wipe",
    "manifest",
    "verify",
    "compare",
    "timeline",
    "carve",
    "doctor",
    "extractors",
}


def _console(args: Any, *, stderr: bool = False) -> Console:
    return make_console(no_color=bool(getattr(args, "no_color", False)), stderr=stderr)


def _emit_text(text: str, output: str | None) -> None:
    if not text.endswith("\n"):
        text += "\n"
    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    else:
        try:
            sys.stdout.write(text)
            sys.stdout.flush()
        except BrokenPipeError:
            pass


def _emit_json(payload: Any, output: str | None) -> None:
    _emit_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), output)


def _format_scan_reports(
    reports: list[Any],
    args: Any,
    input_errors: list[str],
) -> int:
    exit_code = 1 if input_errors or any(report.errors for report in reports) else 0
    if args.json:
        payload: Any
        if len(reports) == 1 and not args.summary and not input_errors:
            payload = reports[0].to_dict()
        else:
            payload = {
                "reports": [report.to_dict() for report in reports],
                "errors": input_errors,
            }
        _emit_json(payload, args.output)
        return exit_code
    if args.csv:
        _emit_text(reports_csv(reports), args.output)
        return exit_code
    if args.markdown:
        _emit_text(reports_markdown(reports), args.output)
        return exit_code

    console = _console(args)
    if args.output:
        with Path(args.output).open("w", encoding="utf-8") as handle:
            file_console = Console(
                file=handle, no_color=True, force_terminal=False, highlight=False, width=120
            )
            _render_scans_rich(reports, args, file_console)
    else:
        _render_scans_rich(reports, args, console)
    for error in input_errors:
        console.print(f"[bold red]Error:[/bold red] {error}")
    return exit_code


def _render_scans_rich(reports: list[Any], args: Any, console: Console) -> None:
    if not reports:
        console.print("No files matched.")
    elif args.summary or len(reports) > 1:
        render_summary(reports, console)
        if args.summary and not args.full:
            return
    for report in reports:
        if (len(reports) == 1 and not args.summary) or args.full:
            render_report(report, console)
        else:
            for error in report.errors:
                console.print(f"[red]{report.path}: {error}[/red]")


def cmd_scan(args: Any) -> int:
    if not args.paths:
        _console(args, stderr=True).print("[bold red]Error:[/bold red] no input paths provided")
        return 2
    invalid = []
    if args.hash_bytes < 0:
        invalid.append("--hash-bytes must be >= 0")
    if args.strings is not None and args.strings < 1:
        invalid.append("--strings must be >= 1")
    if args.strings_min < 1:
        invalid.append("--strings-min must be >= 1")
    if args.strings_bytes < 1:
        invalid.append("--strings-bytes must be >= 1")
    if args.entropy_blocks < 1:
        invalid.append("--entropy-blocks must be >= 1")
    if args.max_analysis_bytes < 1:
        invalid.append("--max-analysis-bytes must be >= 1")
    if args.max_entries < 1:
        invalid.append("--max-entries must be >= 1")
    for raw_algorithm in args.hash or ():
        normalized = normalize_algorithm(raw_algorithm)
        try:
            hashlib.new(normalized)
        except ValueError, TypeError:
            invalid.append(f"unsupported hash algorithm: {raw_algorithm}")
    if invalid:
        console = _console(args, stderr=True)
        for problem in invalid:
            console.print(f"[bold red]Error:[/bold red] {problem}")
        return 2
    algorithms = tuple(args.hash) if args.hash else ScanOptions().hash_algorithms
    options = ScanOptions(
        hash_algorithms=algorithms,
        hash_bytes=args.hash_bytes or 0,
        deep=args.deep,
        strings=args.strings if args.strings is not None else 0,
        strings_min_length=args.strings_min,
        strings_bytes=args.strings_bytes,
        indicators=args.indicators,
        entropy_blocks=args.entropy_blocks,
        max_analysis_bytes=args.max_analysis_bytes,
        max_container_entries=args.max_entries,
        use_external_tools=not args.no_external_tools,
        plugins=not args.no_plugins,
        explain=bool(getattr(args, "explain", False)),
    )
    if args.single:
        # Explicit single-path mode: errors are reported as a JSON/report section.
        reports = [scan_path(args.paths[0], options)]
        reports_and_errors = (reports, [])
    else:
        reports, errors = scan_many(
            args.paths,
            options,
            recursive=args.recursive,
            follow_symlinks=args.follow_symlinks,
        )
        reports_and_errors = (reports, errors)
    reports, errors = reports_and_errors
    return _format_scan_reports(reports, args, errors)


def _split_assignment(raw: str, flag: str) -> tuple[str, str]:
    if "=" not in raw:
        raise ValueError(f"{flag} expects KEY=VALUE, got {raw!r}")
    key, value = raw.split("=", 1)
    key = key.strip()
    if not key:
        raise ValueError(f"{flag} has an empty key")
    return key, value


def _parse_key_values(values: list[str] | None, flag: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in values or []:
        key, value = _split_assignment(raw, flag)
        result[key] = value
    return result


def cmd_strip(args: Any) -> int:
    paths, errors = expand_paths(args.paths, recursive=args.recursive)
    results: list[dict[str, Any]] = []
    if args.output and len(paths) > 1:
        errors.append(
            "--output can only be used with a single input path (use --output-dir for many)"
        )
        paths = []
    if args.output and args.output_dir:
        errors.append("use either --output or --output-dir, not both")
        paths = []
    if args.in_place and (args.output or args.output_dir):
        errors.append("use either --in-place or --output/--output-dir, not both")
        paths = []
    for path in paths:
        if args.dry_run:
            from rattlescan.detection import detect_file

            if not path.is_file():
                results.append(
                    {
                        "path": str(path),
                        "success": False,
                        "format": "unknown",
                        "message": f"not a regular file: {path}",
                        "method": "",
                        "details": [],
                    }
                )
                continue
            try:
                detection = detect_file(path)
            except Exception as exc:
                results.append(
                    {
                        "path": str(path),
                        "success": False,
                        "format": "error",
                        "message": f"detection failed: {type(exc).__name__}: {exc}",
                        "method": "",
                        "details": [],
                    }
                )
                continue
            from rattlescan.cleaners import plan_cleaner

            plan = plan_cleaner(path, detection)
            if plan.cleaner is None:
                results.append(
                    {
                        "path": str(path),
                        "success": False,
                        "format": plan.format_id or detection.format_id or detection.family,
                        "message": plan.reason or "no embedded metadata cleaner available",
                        "method": "",
                        "details": [f"detected {detection.mime or detection.family}"],
                    }
                )
                continue
            results.append(
                {
                    "path": str(path),
                    "success": True,
                    "format": detection.format_id or detection.family,
                    "message": "would clean (dry run)",
                    "method": "",
                    "details": [f"detected {detection.mime or detection.family}"],
                }
            )
            continue
        if args.in_place:
            dst = path
        elif args.output:
            dst = Path(args.output)
        elif args.output_dir:
            dst = Path(args.output_dir) / f"{path.stem}.cleaned{path.suffix}"
        else:
            dst = path.with_name(f"{path.stem}.cleaned{path.suffix}")
        options = StripOptions(
            keep_icc=not args.no_keep_icc,
            keep_orientation=not args.no_keep_orientation,
            strip_embedded=args.strip_embedded,
            password=args.password,
        )
        result = strip_file(path, dst, options)
        results.append(
            {
                "path": str(path),
                "destination": str(dst),
                "success": result.success,
                "format": result.format_id,
                "message": result.message,
                "method": result.method,
                "details": result.details,
            }
        )

    failed = any(not entry["success"] for entry in results) or bool(errors)
    if args.json:
        _emit_json({"results": results, "errors": errors}, None)
        return 1 if failed else 0
    console = _console(args)
    for entry in results:
        if entry["success"]:
            style = "green"
            label = "OK"
        else:
            style = "bold red"
            label = "FAILED"
        console.print(f"[{style}]{label}[/{style}] {entry['path']} - {entry['message']}")
        if entry.get("destination"):
            console.print(f"  → {entry['destination']} ({entry.get('method') or 'n/a'})")
        for detail in entry.get("details", []):
            console.print(f"  • {detail}")
    for error in errors:
        console.print(f"[bold red]Error:[/bold red] {error}")
    return 1 if failed else 0


def cmd_set(args: Any) -> int:
    try:
        xattrs = _parse_key_values(args.xattr, "--xattr")
        tags = _parse_key_values(args.tag, "--tag")
        exif = _parse_key_values(args.exif, "--exif")
    except ValueError as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    gps: tuple[float, float] | None = None
    if args.gps is not None:
        try:
            parts = [p.strip() for p in args.gps.replace(" ", ",").split(",") if p.strip()]
            if len(parts) != 2:
                raise ValueError
            gps = (float(parts[0]), float(parts[1]))
            if not (-90 <= gps[0] <= 90 and -180 <= gps[1] <= 180):
                raise ValueError
        except ValueError:
            _console(args, stderr=True).print(
                "[bold red]Error:[/bold red] --gps must be LAT,LON in decimal degrees"
            )
            return 2
    chmod = None
    if args.chmod is not None:
        try:
            chmod = int(args.chmod, 8)
        except ValueError:
            _console(args, stderr=True).print(
                "[bold red]Error:[/bold red] --chmod expects an octal mode such as 0644"
            )
            return 2
    mtime = None
    atime = None
    try:
        if args.mtime is not None:
            mtime = parse_timestamp(args.mtime)
        if args.atime is not None:
            atime = parse_timestamp(args.atime)
    except ValueError as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2

    if not any(
        (
            mtime is not None,
            atime is not None,
            chmod is not None,
            xattrs,
            args.remove_xattr,
            tags,
            args.remove_tag,
            exif,
            args.remove_exif,
            gps is not None,
        )
    ):
        _console(args, stderr=True).print(
            "[bold red]Error:[/bold red] nothing to change; provide at least one --mtime/--atime/--chmod/"
            "--xattr/--tag/--exif/--gps option"
        )
        return 2

    options = SetOptions(
        mtime=mtime,
        atime=atime,
        chmod=chmod,
        xattrs=xattrs,
        remove_xattrs=list(args.remove_xattr or []),
        tags=tags,
        remove_tags=list(args.remove_tag or []),
        exif=exif,
        remove_exif=list(args.remove_exif or []),
        gps=gps,
    )
    paths, errors = expand_paths(args.paths, recursive=args.recursive)
    results: list[dict[str, Any]] = []
    for path in paths:
        if args.dry_run:
            try:
                st = path.lstat()
            except OSError as exc:
                results.append(
                    {"path": str(path), "success": False, "changes": [], "error": str(exc)}
                )
                continue
            if stat.S_ISLNK(st.st_mode):
                results.append(
                    {
                        "path": str(path),
                        "success": False,
                        "changes": [],
                        "error": "refusing to follow symlink while editing metadata",
                    }
                )
                continue
            if not stat.S_ISREG(st.st_mode):
                results.append(
                    {
                        "path": str(path),
                        "success": False,
                        "changes": [],
                        "error": "refusing to edit non-regular file",
                    }
                )
                continue
            results.append(
                {
                    "path": str(path),
                    "success": True,
                    "changes": ["dry run - no changes applied"],
                }
            )
            continue
        try:
            changes = set_metadata(path, options)
            results.append({"path": str(path), "success": True, "changes": changes})
        except Exception as exc:
            results.append(
                {
                    "path": str(path),
                    "success": False,
                    "changes": [],
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )

    failed = any(not entry["success"] for entry in results) or bool(errors)
    if args.json:
        _emit_json({"results": results, "errors": errors}, None)
        return 1 if failed else 0
    console = _console(args)
    for entry in results:
        if entry["success"]:
            console.print(f"[green]OK[/green] {entry['path']}")
            for change in entry["changes"]:
                console.print(f"  • {change}")
        else:
            console.print(f"[bold red]FAILED[/bold red] {entry['path']} - {entry.get('error')}")
    for error in errors:
        console.print(f"[bold red]Error:[/bold red] {error}")
    return 1 if failed else 0


def cmd_wipe(args: Any) -> int:
    try:
        method = normalize_method(args.method)
        if args.passes is not None:
            if args.passes < 1:
                raise ValueError("--passes must be a positive integer")
            if method not in {"random", "zero"}:
                raise ValueError(
                    f"--passes only applies to the random and zero methods, not {method!r}"
                )
    except ValueError as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    options = WipeOptions(
        method=method,
        passes=args.passes,
        verify=args.verify,
        shuffle_name=not args.no_shuffle_name,
        recursive=args.recursive,
        dry_run=args.dry_run,
        force=args.force,
    )
    if not args.dry_run and not args.yes:
        if not sys.stdin.isatty():
            _console(args, stderr=True).print(
                "[bold red]Error:[/bold red] refusing to wipe in non-interactive mode without --yes"
            )
            return 2
        console = _console(args)
        if not Confirm.ask(
            f"[bold red]Permanently wipe {len(args.paths)} path(s) with {method}?[/bold red]",
            console=console,
            default=False,
        ):
            console.print("Aborted.")
            return 130

    from rattlescan.wiper import WipeReport

    combined = WipeReport(dry_run=options.dry_run, method=method)
    for raw in args.paths:
        report = wipe_path(raw, options)
        combined.outcomes.extend(report.outcomes)
        combined.errors.extend(report.errors)
        combined.dirs_removed += report.dirs_removed
        combined.bytes_wiped += report.bytes_wiped
        if report.method:
            combined.method = report.method
        combined.passes = max(combined.passes, report.passes)

    failed = bool(combined.errors) or any(outcome.error for outcome in combined.outcomes)
    if args.json:
        _emit_json(dataclasses.asdict(combined), None)
        return 1 if failed else 0
    console = _console(args)
    render_wipe_report(combined, console)
    return 1 if failed else 0


def cmd_manifest(args: Any) -> int:
    algorithms = tuple(args.algorithm) if args.algorithm else DEFAULT_ALGORITHMS
    try:
        manifest, errors = create_manifest(
            args.paths,
            algorithms=algorithms,
            recursive=args.recursive,
            base_dir=Path(args.base).resolve() if args.base else None,
        )
    except ValueError as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    if args.format == "sha256sum":
        if "sha256" not in algorithms:
            _console(args, stderr=True).print(
                "[bold red]Error:[/bold red] sha256sum output requires the sha256 algorithm"
            )
            return 2
        _emit_text(manifest_to_sha256sum(manifest), args.output)
    else:
        _emit_json(manifest, args.output)
    if errors:
        console = _console(args, stderr=True)
        for error in errors:
            console.print(f"[bold red]Error:[/bold red] {error}")
        return 1
    return 0


def cmd_verify(args: Any) -> int:
    manifest_path = Path(args.manifest)
    if not manifest_path.is_file():
        _console(args, stderr=True).print(
            f"[bold red]Error:[/bold red] manifest not found: {manifest_path}"
        )
        return 2
    try:
        manifest = load_manifest(manifest_path)
        base_override = Path(args.base).resolve() if args.base else None
        result = verify_manifest(
            manifest, manifest_dir=manifest_path.parent, base_override=base_override
        )
    except Exception as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    if args.json:
        _emit_json(dataclasses.asdict(result), None)
    else:
        console = _console(args)
        summary = (
            f"Checked {result.checked} file(s): "
            f"{'OK' if result.ok else 'FAILED'} - "
            f"{len(result.modified)} modified, {len(result.missing)} missing, "
            f"{len(result.errors)} error(s), {len(result.mtime_changed)} mtime-only change(s)"
        )
        console.print(f"[{'green' if result.ok else 'bold red'}]{summary}[/]")
        for item in result.modified:
            console.print(f"  modified: {item}")
        for item in result.missing:
            console.print(f"  missing: {item}")
        for item in result.mtime_changed:
            console.print(f"  mtime changed (content unchanged): {item}")
        for item in result.errors:
            console.print(f"  error: {item}")
    return 0 if result.ok else 1


def cmd_compare(args: Any) -> int:
    if args.strings < 0:
        _console(args, stderr=True).print("[bold red]Error:[/bold red] --strings must be >= 0")
        return 2
    options = ScanOptions(
        deep=args.deep,
        strings=args.strings or 0,
        indicators=args.indicators or args.deep,
        plugins=not args.no_plugins,
        use_external_tools=not args.no_external_tools,
    )
    left = scan_path(args.left, options)
    right = scan_path(args.right, options)
    diffs = diff_reports(left, right)
    if args.json:
        _emit_json(
            {
                "left": left.path,
                "right": right.path,
                "differences": diff_to_dict(diffs),
                "errors": [*left.errors, *right.errors],
            },
            args.output,
        )
    elif args.markdown:
        lines = ["| Section | Field | Status | Left | Right |", "| --- | --- | --- | --- | --- |"]
        lines.extend(
            f"| {entry.section} | {entry.label} | {entry.status} | "
            f"{entry.left.replace('|', '\\\\|')} | {entry.right.replace('|', '\\\\|')} |"
            for entry in diffs
        )
        _emit_text("\n".join(lines) + "\n", args.output)
    elif args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as handle:
            file_console = Console(
                file=handle, no_color=True, force_terminal=False, highlight=False, width=120
            )
            render_diff(left.path, right.path, diffs, file_console)
    else:
        render_diff(left.path, right.path, diffs, _console(args))
    return 1 if left.errors or right.errors else 0


def cmd_timeline(args: Any) -> int:
    try:
        since = parse_timestamp(args.since) if args.since else None
        until = parse_timestamp(args.until) if args.until else None
    except ValueError as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 2
    if since is not None and until is not None and since > until:
        _console(args, stderr=True).print(
            "[bold red]Error:[/bold red] --since must not be later than --until"
        )
        return 2
    events, errors = collect_timeline([Path(path) for path in args.paths], since=since, until=until)
    if args.json:
        _emit_json(
            {"events": [event_to_dict(event) for event in events], "errors": errors},
            args.output,
        )
    else:
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("w", encoding="utf-8") as handle:
                file_console = Console(
                    file=handle, no_color=True, force_terminal=False, highlight=False, width=120
                )
                render_timeline(events, file_console)
        else:
            render_timeline(events, _console(args))
        for error in errors:
            _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {error}")
    return 1 if errors else 0


def cmd_carve(args: Any) -> int:
    if args.max_size < 1:
        _console(args, stderr=True).print("[bold red]Error:[/bold red] --max-size must be >= 1")
        return 2
    if args.max_items < 1:
        _console(args, stderr=True).print("[bold red]Error:[/bold red] --max-items must be >= 1")
        return 2
    source = Path(args.file)
    if not source.is_file():
        _console(args, stderr=True).print(
            f"[bold red]Error:[/bold red] file not found or not a regular file: {source}"
        )
        return 2
    try:
        items, errors = carve_file(
            source,
            Path(args.output_dir) if args.output_dir else None,
            dry_run=args.dry_run,
            max_size=args.max_size,
            max_items=args.max_items,
        )
    except OSError as exc:
        _console(args, stderr=True).print(f"[bold red]Error:[/bold red] {exc}")
        return 1
    if args.json:
        _emit_json(
            {"items": [dataclasses.asdict(item) for item in items], "errors": errors},
            None,
        )
    else:
        console = _console(args)
        render_carves(items, console)
        for error in errors:
            console.print(f"[yellow]{error}[/yellow]")
    return 1 if errors else 0


def cmd_doctor(args: Any) -> int:
    section = doctor_section()
    if args.json:
        _emit_json(section.to_dict(), None)
        return 0
    console = _console(args)
    render_sections([section], console)
    return 0


def cmd_extractors(args: Any) -> int:
    specs = list_extractors(include_plugins=not args.no_plugins)
    if args.json:
        _emit_json(
            [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "plugin": spec.plugin,
                }
                for spec in specs
            ],
            None,
        )
        return 0
    console = _console(args)
    for spec in specs:
        kind = "plugin" if spec.plugin else "built-in"
        console.print(f"[bold cyan]{spec.name}[/bold cyan] ({kind}) - {spec.description}")
    return 0


def _ns(**kwargs: Any) -> SimpleNamespace:
    return SimpleNamespace(**kwargs)


def _run_cmd(func, **kwargs: Any) -> int:
    return int(func(_ns(**kwargs)))


@click.group(
    cls=RichGroup,
    context_settings={"help_option_names": ["-h", "--help"], "max_content_width": 100},
)
@click.version_option(
    __version__, "--version", prog_name="rattlescan", message="rattlescan %(version)s"
)
def cli() -> None:
    """Universal forensic metadata scanner, analyzer, editor, sanitizer and secure wiper.

    Running ``rattlescan FILE`` is shorthand for ``rattlescan scan FILE``.
    """


@cli.command("scan", cls=RichCommand, help="Inspect metadata and analyze files (default).")
@click.argument("paths", nargs=-1)
@click.option("-r", "--recursive", is_flag=True, help="Recurse into directories.")
@click.option("--follow-symlinks", is_flag=True, help="Follow directory symlinks while recursing.")
@click.option(
    "--deep",
    is_flag=True,
    help="Deep analysis (strings, indicators, embedded signatures).",
)
@click.option(
    "--strings",
    is_flag=False,
    flag_value=60,
    default=None,
    type=int,
    metavar="[N]",
    help="Extract up to N printable strings (default 60 when given without N).",
)
@click.option(
    "--strings-min", type=int, default=4, show_default=True, help="Minimum string length."
)
@click.option(
    "--strings-bytes",
    type=int,
    default=4 * 1024 * 1024,
    show_default=True,
    help="Maximum bytes sampled for strings (default 4 MiB).",
)
@click.option(
    "--indicators",
    "--iocs",
    "indicators",
    is_flag=True,
    help="Scan for URLs, emails, keys, tokens.",
)
@click.option(
    "--hash",
    "hash_algorithms",
    multiple=True,
    metavar="ALGO",
    help="Hash algorithm (repeatable; default sha256, sha1, md5, blake2b).",
)
@click.option(
    "--hash-bytes",
    type=int,
    default=0,
    show_default=True,
    help="Hash only first N bytes (0 = full file).",
)
@click.option(
    "--entropy-blocks",
    type=int,
    default=8,
    show_default=True,
    help="Entropy blocks to sample.",
)
@click.option(
    "--max-analysis-bytes",
    type=int,
    default=8 * 1024 * 1024,
    show_default=True,
    help="Maximum bytes for bounded deep analysis.",
)
@click.option(
    "--max-entries",
    type=int,
    default=200,
    show_default=True,
    help="Maximum archive/container entries to list.",
)
@click.option("--no-external-tools", is_flag=True, help="Disable ffprobe and other external tools.")
@click.option("--no-plugins", is_flag=True, help="Do not load entry-point extractor plugins.")
@click.option(
    "--explain",
    is_flag=True,
    help="Include detailed risk evidence and ByteMap segments in the Risk Assessment.",
)
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--csv", "csv_output", is_flag=True, help="Output CSV (scan only).")
@click.option("--markdown", "--md", "markdown_output", is_flag=True, help="Output Markdown.")
@click.option("--summary", is_flag=True, help="Print a compact summary table.")
@click.option("--full", is_flag=True, help="With --summary, also print full reports.")
@click.option("--single", is_flag=True, help="Treat first path literally without expansion.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
@click.option("-o", "--output", help="Write formatted output to a file.")
def scan_cmd(
    paths: tuple[str, ...],
    recursive: bool,
    follow_symlinks: bool,
    deep: bool,
    strings: int | None,
    strings_min: int,
    strings_bytes: int,
    indicators: bool,
    hash_algorithms: tuple[str, ...],
    hash_bytes: int,
    entropy_blocks: int,
    max_analysis_bytes: int,
    max_entries: int,
    no_external_tools: bool,
    no_plugins: bool,
    explain: bool,
    json_output: bool,
    csv_output: bool,
    markdown_output: bool,
    summary: bool,
    full: bool,
    single: bool,
    no_color: bool,
    output: str | None,
) -> int:
    return _run_cmd(
        cmd_scan,
        paths=paths,
        recursive=recursive,
        follow_symlinks=follow_symlinks,
        deep=deep,
        strings=strings,
        strings_min=strings_min,
        strings_bytes=strings_bytes,
        indicators=indicators,
        hash=hash_algorithms,
        hash_bytes=hash_bytes,
        entropy_blocks=entropy_blocks,
        max_analysis_bytes=max_analysis_bytes,
        max_entries=max_entries,
        no_external_tools=no_external_tools,
        no_plugins=no_plugins,
        explain=explain,
        json=json_output,
        csv=csv_output,
        markdown=markdown_output,
        summary=summary,
        full=full,
        single=single,
        no_color=no_color,
        output=output,
    )


@cli.command("strip", cls=RichCommand, help="Strip embedded metadata from files.")
@click.argument("paths", nargs=-1, required=True)
@click.option("-i", "--in-place", is_flag=True, help="Replace the input file atomically.")
@click.option("-o", "--output", help="Write cleaned file to this path (single input).")
@click.option("--output-dir", help="Write cleaned files into this directory.")
@click.option("-r", "--recursive", is_flag=True, help="Recurse into directories.")
@click.option("--no-keep-icc", is_flag=True, help="Also remove ICC colour profiles.")
@click.option(
    "--no-keep-orientation",
    is_flag=True,
    help="Do not preserve EXIF Orientation as minimal metadata.",
)
@click.option(
    "--strip-embedded",
    is_flag=True,
    help="Remove trailing/embedded content (PDF attachments, JPEG/PNG appended data).",
)
@click.option("--password", help="Password for encrypted PDFs.")
@click.option("--dry-run", is_flag=True, help="Report what would be cleaned.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def strip_cmd(
    paths: tuple[str, ...],
    in_place: bool,
    output: str | None,
    output_dir: str | None,
    recursive: bool,
    no_keep_icc: bool,
    no_keep_orientation: bool,
    strip_embedded: bool,
    password: str | None,
    dry_run: bool,
    json_output: bool,
    no_color: bool,
) -> int:
    return _run_cmd(
        cmd_strip,
        paths=paths,
        in_place=in_place,
        output=output,
        output_dir=output_dir,
        recursive=recursive,
        no_keep_icc=no_keep_icc,
        no_keep_orientation=no_keep_orientation,
        strip_embedded=strip_embedded,
        password=password,
        dry_run=dry_run,
        json=json_output,
        no_color=no_color,
    )


@cli.command("set", cls=RichCommand, help="Edit filesystem or embedded metadata.")
@click.argument("paths", nargs=-1, required=True)
@click.option("-r", "--recursive", is_flag=True, help="Recurse into directories.")
@click.option("--mtime", help="Modification time (@unix or ISO-8601).")
@click.option("--atime", help="Access time (@unix or ISO-8601).")
@click.option("--chmod", help="Octal permissions, e.g. 0644.")
@click.option(
    "--xattr", multiple=True, metavar="KEY=VALUE", help="Set extended attribute (repeatable)."
)
@click.option(
    "--remove-xattr", multiple=True, metavar="KEY", help="Remove extended attribute (repeatable)."
)
@click.option(
    "--tag", multiple=True, metavar="KEY=VALUE", help="Set audio/PDF/office tag (repeatable)."
)
@click.option("--remove-tag", multiple=True, metavar="KEY", help="Remove tag (repeatable).")
@click.option("--exif", multiple=True, metavar="KEY=VALUE", help="Set image EXIF tag (repeatable).")
@click.option(
    "--remove-exif", multiple=True, metavar="KEY", help="Remove image EXIF tag (repeatable)."
)
@click.option("--gps", metavar="LAT,LON", help="Set GPS coordinates in decimal degrees.")
@click.option("--dry-run", is_flag=True, help="Show what would be changed without writing.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def set_cmd(
    paths: tuple[str, ...],
    recursive: bool,
    mtime: str | None,
    atime: str | None,
    chmod: str | None,
    xattr: tuple[str, ...],
    remove_xattr: tuple[str, ...],
    tag: tuple[str, ...],
    remove_tag: tuple[str, ...],
    exif: tuple[str, ...],
    remove_exif: tuple[str, ...],
    gps: str | None,
    dry_run: bool,
    json_output: bool,
    no_color: bool,
) -> int:
    return _run_cmd(
        cmd_set,
        paths=paths,
        recursive=recursive,
        mtime=mtime,
        atime=atime,
        chmod=chmod,
        xattr=xattr,
        remove_xattr=remove_xattr,
        tag=tag,
        remove_tag=remove_tag,
        exif=exif,
        remove_exif=remove_exif,
        gps=gps,
        dry_run=dry_run,
        json=json_output,
        no_color=no_color,
    )


@cli.command("wipe", cls=RichCommand, help="Securely overwrite and delete files or directories.")
@click.argument("paths", nargs=-1, required=True)
@click.option(
    "--method",
    default="random",
    show_default=True,
    help="random, zero, dod (3-pass) or gutmann (35-pass).",
)
@click.option("--passes", type=int, help="Pass count for random/zero methods.")
@click.option("--verify", is_flag=True, help="Read back and verify the final pass.")
@click.option("--recursive", is_flag=True, help="Recursively wipe directory contents.")
@click.option("--dry-run", is_flag=True, help="Show what would be wiped.")
@click.option("--no-shuffle-name", is_flag=True, help="Do not rename before unlinking.")
@click.option("--force", is_flag=True, help="Allow wiping cwd or its ancestors.")
@click.option("-y", "--yes", is_flag=True, help="Skip interactive confirmation.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def wipe_cmd(
    paths: tuple[str, ...],
    method: str,
    passes: int | None,
    verify: bool,
    recursive: bool,
    dry_run: bool,
    no_shuffle_name: bool,
    force: bool,
    yes: bool,
    json_output: bool,
    no_color: bool,
) -> int:
    return _run_cmd(
        cmd_wipe,
        paths=paths,
        method=method,
        passes=passes,
        verify=verify,
        recursive=recursive,
        dry_run=dry_run,
        no_shuffle_name=no_shuffle_name,
        force=force,
        yes=yes,
        json=json_output,
        no_color=no_color,
    )


@cli.command("manifest", cls=RichCommand, help="Create a hash manifest for files.")
@click.argument("paths", nargs=-1, required=True)
@click.option("-r", "--recursive", is_flag=True, help="Recurse into directories.")
@click.option(
    "--algorithm",
    multiple=True,
    metavar="ALGO",
    help="Hash algorithm (repeatable; default sha256, sha1, md5).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["json", "sha256sum"]),
    default="json",
    show_default=True,
    help="Output format.",
)
@click.option("--base", help="Base directory for stored relative paths.")
@click.option("-o", "--output", help="Write manifest to file.")
def manifest_cmd(
    paths: tuple[str, ...],
    recursive: bool,
    algorithm: tuple[str, ...],
    output_format: str,
    base: str | None,
    output: str | None,
) -> int:
    return _run_cmd(
        cmd_manifest,
        paths=paths,
        recursive=recursive,
        algorithm=algorithm,
        format=output_format,
        base=base,
        output=output,
    )


@cli.command("verify", cls=RichCommand, help="Verify files against a hash manifest.")
@click.argument("manifest")
@click.option("--base", help="Resolve relative manifest paths against this directory.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def verify_cmd(manifest: str, base: str | None, json_output: bool, no_color: bool) -> int:
    return _run_cmd(
        cmd_verify,
        manifest=manifest,
        base=base,
        json=json_output,
        no_color=no_color,
    )


@cli.command("compare", cls=RichCommand, help="Compare metadata between two files.")
@click.argument("left")
@click.argument("right")
@click.option("--deep", is_flag=True, help="Deep analysis on both files.")
@click.option("--strings", type=int, default=0, help="Number of strings to extract.")
@click.option("--indicators", is_flag=True, help="Scan for indicators.")
@click.option("--no-external-tools", is_flag=True, help="Disable ffprobe and external tools.")
@click.option("--no-plugins", is_flag=True, help="Do not load extractor plugins.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--markdown", "--md", "markdown_output", is_flag=True, help="Output Markdown.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
@click.option("-o", "--output", help="Write output to file (JSON/Markdown).")
def compare_cmd(
    left: str,
    right: str,
    deep: bool,
    strings: int,
    indicators: bool,
    no_external_tools: bool,
    no_plugins: bool,
    json_output: bool,
    markdown_output: bool,
    no_color: bool,
    output: str | None,
) -> int:
    return _run_cmd(
        cmd_compare,
        left=left,
        right=right,
        deep=deep,
        strings=strings,
        indicators=indicators,
        no_external_tools=no_external_tools,
        no_plugins=no_plugins,
        json=json_output,
        markdown=markdown_output,
        no_color=no_color,
        output=output,
    )


@cli.command("timeline", cls=RichCommand, help="Build a filesystem timestamp timeline.")
@click.argument("paths", nargs=-1, required=True)
@click.option("--since", help="Only events at/after this time (@unix or ISO-8601).")
@click.option("--until", help="Only events at/before this time (@unix or ISO-8601).")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
@click.option("-o", "--output", help="Write output to file.")
def timeline_cmd(
    paths: tuple[str, ...],
    since: str | None,
    until: str | None,
    json_output: bool,
    no_color: bool,
    output: str | None,
) -> int:
    return _run_cmd(
        cmd_timeline,
        paths=paths,
        since=since,
        until=until,
        json=json_output,
        no_color=no_color,
        output=output,
    )


@cli.command("carve", cls=RichCommand, help="Carve embedded files by signature.")
@click.argument("file")
@click.option("-o", "--output-dir", help="Directory to write carved objects into.")
@click.option("--dry-run", is_flag=True, help="Only list carved objects.")
@click.option(
    "--max-size",
    type=int,
    default=64 * 1024 * 1024,
    show_default=True,
    help="Maximum bytes per carved object.",
)
@click.option(
    "--max-items", type=int, default=100, show_default=True, help="Maximum objects to carve."
)
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def carve_cmd(
    file: str,
    output_dir: str | None,
    dry_run: bool,
    max_size: int,
    max_items: int,
    json_output: bool,
    no_color: bool,
) -> int:
    return _run_cmd(
        cmd_carve,
        file=file,
        output_dir=output_dir,
        dry_run=dry_run,
        max_size=max_size,
        max_items=max_items,
        json=json_output,
        no_color=no_color,
    )


@cli.command("doctor", cls=RichCommand, help="Check environment, dependencies and capabilities.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def doctor_cmd(json_output: bool, no_color: bool) -> int:
    return _run_cmd(cmd_doctor, json=json_output, no_color=no_color)


@cli.command("extractors", cls=RichCommand, help="List registered extractors.")
@click.option("--no-plugins", is_flag=True, help="Do not load extractor plugins.")
@click.option("--json", "json_output", is_flag=True, help="Output JSON.")
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def extractors_cmd(no_plugins: bool, json_output: bool, no_color: bool) -> int:
    return _run_cmd(
        cmd_extractors,
        no_plugins=no_plugins,
        json=json_output,
        no_color=no_color,
    )


@cli.command(
    "interactive",
    cls=RichCommand,
    help="Launch the hardened interactive shell (menu-driven scan/strip/edit/wipe).",
)
@click.argument("path", required=False)
@click.option("--no-color", is_flag=True, help="Disable ANSI colours.")
def interactive_cmd(path: str | None, no_color: bool) -> int:
    from rattlescan.interactive import run_interactive

    return run_interactive(path, no_color=no_color)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        with contextlib.suppress(click.exceptions.Exit, SystemExit):
            cli.main(args=["--help"], prog_name="rattlescan", standalone_mode=False)
        return 0
    if argv[0] not in SUBCOMMANDS and argv[0] not in {"-h", "--help", "--version"}:
        # Backwards-compatible shorthand: `rattlescan FILE [options]` scans.
        argv = ["scan", *argv]
    # Help/version use Click's standalone exit path (raises SystemExit(0));
    # normal commands return an integer exit code to callers.
    show_help = any(token in {"-h", "--help", "--version"} for token in argv)
    try:
        result = cli.main(args=argv, prog_name="rattlescan", standalone_mode=show_help)
        return int(result) if isinstance(result, int) else 0
    except click.exceptions.Exit as exc:
        return int(exc.exit_code)
    except click.ClickException as exc:
        exc.show()
        return int(exc.exit_code)
    except click.Abort:
        return 130
