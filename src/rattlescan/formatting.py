"""Output rendering: Rich tables, JSON, Markdown and CSV."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from rattlescan.diff import DiffEntry
from rattlescan.models import Item, ScanReport, Section, jsonable
from rattlescan.utils import human_size


def make_console(*, no_color: bool = False, stderr: bool = False) -> Console:
    return Console(stderr=stderr, no_color=no_color, highlight=False, soft_wrap=False)


def _severity_style(item: Item) -> str:
    if item.severity == "critical":
        return "bold red"
    if item.severity == "warning":
        return "yellow"
    return ""


def _format_value(item: Item) -> str:
    if isinstance(item.value, list | tuple):
        return ", ".join(str(v) for v in item.value)
    return item.display_value


def _section_table(section: Section) -> Table:
    table = Table(
        show_header=True,
        header_style="bold cyan",
        box=box.SIMPLE_HEAD,
        expand=True,
        padding=(0, 1),
    )
    table.add_column("Field", style="bold", no_wrap=True)
    table.add_column("Value", overflow="fold")
    for item in section.items:
        style = _severity_style(item)
        value_text = Text(_format_value(item), style=style)
        if item.detail:
            value_text.append(f"\n{TechniqueStyle.detail(item.detail)}", style="dim")
        label_text = Text(item.label, style=style)
        table.add_row(label_text, value_text)
    if section.error and not section.items:
        table.add_row("Error", Text(section.error, style="bold red"))
    return table


class TechniqueStyle:
    @staticmethod
    def detail(text: str) -> str:
        return text


def render_sections(
    sections: Iterable[Section], console: Console, *, title: str | None = None
) -> None:
    sections = list(sections)
    if title:
        console.print(Text(title, style="bold cyan"))
    for section in sections:
        border = (
            "red" if any(i.severity in {"warning", "critical"} for i in section.items) else "blue"
        )
        console.print(
            Panel(
                _section_table(section),
                title=f"[bold]{section.name}[/bold]",
                title_align="left",
                border_style=border,
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )


def render_report(report: ScanReport, console: Console) -> None:
    warnings = report.warnings
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold cyan")
    grid.add_column(overflow="fold")
    grid.add_row("Path", report.path)
    if report.size is not None:
        grid.add_row("Size", f"{report.size:,} bytes ({human_size(report.size)})")
    grid.add_row("Analyzed", report.generated_at)
    warning_style = "bold yellow" if warnings else "green"
    grid.add_row("Warnings", Text(f"{len(warnings)}", style=warning_style))
    console.print(
        Panel(
            grid,
            title=f"[bold]Rattlescan[/bold] — {Path(report.path).name}",
            border_style="cyan",
            box=box.ROUNDED,
        )
    )
    render_sections(report.sections, console)
    if report.errors:
        console.print(Text("Extractor errors:", style="bold red"))
        for error in report.errors:
            console.print(f"  [red]•[/red] {error}")
    for section_name, item in warnings:
        style = "bold red" if item.severity == "critical" else "yellow"
        suffix = f" — {item.detail}" if item.detail else ""
        console.print(
            f"[{style}]⚠ {section_name}: {item.label}: {item.display_value}{suffix}[/{style}]"
        )
    console.print(
        Text(
            f"Analyzed {len(report.sections)} section(s), {len(report.items)} field(s), {len(warnings)} warning(s).",
            style="dim",
        )
    )


def render_summary(reports: list[ScanReport], console: Console) -> None:
    table = Table(
        title="Rattlescan Summary", box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True
    )
    table.add_column("Path", overflow="fold")
    table.add_column("Type", overflow="fold")
    table.add_column("Size", justify="right")
    table.add_column("Warnings", justify="right")
    table.add_column("SHA-256", overflow="fold")
    for report in reports:
        filetype = report.get_section("File Type Identification")
        mime = filetype.find("MIME Type").value if filetype and filetype.find("MIME Type") else "?"
        filetype.find("Description").value if filetype and filetype.find("Description") else ""
        hashes = report.get_section("Cryptographic Hashes")
        sha256 = hashes.find("SHA-256").value if hashes and hashes.find("SHA-256") else ""
        warning_count = len(report.warnings)
        style = "yellow" if warning_count else "green"
        table.add_row(
            report.path,
            str(mime),
            human_size(report.size or 0),
            Text(str(warning_count), style=style),
            str(sha256)[:16] + ("…" if len(str(sha256)) > 16 else ""),
        )
    console.print(table)
    if any(report.errors for report in reports):
        for report in reports:
            for error in report.errors:
                console.print(f"[red]{report.path}: {error}[/red]")


def reports_json_text(reports: list[ScanReport]) -> str:
    payload: Any = (
        reports[0].to_dict() if len(reports) == 1 else [report.to_dict() for report in reports]
    )
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def reports_markdown(reports: list[ScanReport]) -> str:
    lines: list[str] = []
    for report in reports:
        lines.append(f"# {Path(report.path).name}")
        lines.append("")
        lines.append(f"- **Path:** `{report.path}`")
        if report.size is not None:
            lines.append(f"- **Size:** {report.size:,} bytes ({human_size(report.size)})")
        lines.append(f"- **Analyzed:** {report.generated_at}")
        lines.append("")
        for section in report.sections:
            lines.append(f"## {section.name}")
            lines.append("")
            lines.append("| Field | Value | Severity |")
            lines.append("| --- | --- | --- |")
            for item in section.items:
                label = item.label.replace("|", "\\|")
                value = _format_value(item).replace("|", "\\|").replace("\n", " ")
                if item.detail:
                    value += f" ({item.detail.replace('|', '\\|')})"
                lines.append(f"| {label} | {value} | {item.severity} |")
            if section.error:
                lines.append(f"\n**Error:** {section.error}")
            lines.append("")
        if report.errors:
            lines.append("## Extractor errors")
            lines.extend(f"- {error}" for error in report.errors)
            lines.append("")
    return "\n".join(lines)


def reports_csv(reports: list[ScanReport]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["path", "section", "label", "value", "severity", "detail"])
    for report in reports:
        for section in report.sections:
            for item in section.items:
                writer.writerow(
                    [
                        report.path,
                        section.name,
                        item.label,
                        _format_value(item),
                        item.severity,
                        item.detail or "",
                    ]
                )
    return buffer.getvalue()


def render_diff(left_path: str, right_path: str, diffs: list[DiffEntry], console: Console) -> None:
    table = Table(
        title="Metadata Differences", box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True
    )
    table.add_column("Section")
    table.add_column("Field")
    table.add_column("Status")
    table.add_column(left_path, overflow="fold")
    table.add_column(right_path, overflow="fold")
    for entry in diffs:
        style = {"added": "green", "removed": "red", "changed": "yellow"}.get(entry.status, "")
        table.add_row(
            entry.section,
            entry.label,
            Text(entry.status, style=style),
            entry.left,
            entry.right,
        )
    if not diffs:
        console.print("[green]No metadata differences found.[/green]")
        return
    console.print(table)
    console.print(Text(f"{len(diffs)} difference(s)", style="dim"))


def render_wipe_report(report: Any, console: Console) -> None:
    label = "DRY RUN — nothing was modified" if report.dry_run else "Wipe Report"
    table = Table(title=label, box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True)
    table.add_column("Path", overflow="fold")
    table.add_column("Size", justify="right")
    table.add_column("Passes", justify="right")
    table.add_column("Status")
    table.add_column("Notes", overflow="fold")
    for outcome in report.outcomes:
        status = (
            "error"
            if outcome.error
            else ("would wipe" if report.dry_run else ("wiped" if outcome.removed else "skipped"))
        )
        notes = list(outcome.notes)
        if outcome.error:
            notes.insert(0, outcome.error)
        if outcome.verified:
            notes.append("verified")
        if outcome.renamed_to:
            notes.append("renamed before unlink")
        style = "green" if outcome.removed or report.dry_run else "red"
        table.add_row(
            outcome.path,
            human_size(outcome.size),
            str(outcome.passes),
            Text(status, style=style),
            "; ".join(notes),
        )
    if report.outcomes:
        console.print(table)
    if report.dirs_removed:
        console.print(Text(f"Directories removed: {report.dirs_removed}", style="dim"))
    if report.method:
        console.print(
            Text(
                f"Method: {report.method} — {report.passes} pass(es), total {human_size(report.bytes_wiped)} "
                f"{'would be wiped' if report.dry_run else 'wiped'}.",
                style="dim",
            )
        )
    for error in report.errors:
        console.print(Text(f"Error: {error}", style="bold red"))


def render_timeline(events: list[Any], console: Console) -> None:
    table = Table(
        title="Filesystem Timeline", box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True
    )
    table.add_column("Timestamp (UTC)")
    table.add_column("Event")
    table.add_column("Size", justify="right")
    table.add_column("Path", overflow="fold")
    from datetime import UTC, datetime

    for event in events:
        stamp = datetime.fromtimestamp(event.timestamp, UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        table.add_row(stamp, event.kind, human_size(event.size), event.path)
    console.print(table)
    console.print(Text(f"{len(events)} timeline event(s)", style="dim"))


def render_carves(items: list[Any], console: Console) -> None:
    if not items:
        console.print("No carved objects found.")
        return
    table = Table(
        title="Carved Objects", box=box.SIMPLE_HEAD, header_style="bold cyan", expand=True
    )
    table.add_column("Offset")
    table.add_column("Format")
    table.add_column("Size", justify="right")
    table.add_column("Output", overflow="fold")
    table.add_column("Note", overflow="fold")
    for item in items:
        note = item.note or ("" if item.bounded else "end marker not bounded")
        table.add_row(
            f"0x{item.offset:08x}",
            item.format_id,
            human_size(item.size),
            item.output or "(dry run / not written)",
            note,
        )
    console.print(table)


def section_to_dict(section: Section) -> dict[str, Any]:
    return section.to_dict()


def to_jsonable(value: Any) -> Any:
    return jsonable(value)
