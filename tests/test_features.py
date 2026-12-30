"""Tests for diffing, timelines, carving, doctor, formatting and plugins."""

from __future__ import annotations

import os
from pathlib import Path

from conftest import make_jpeg, make_pdf
from rattlescan.carve import carve_file
from rattlescan.context import ScanOptions
from rattlescan.diff import diff_reports, diff_to_dict
from rattlescan.doctor import doctor_section
from rattlescan.editor import SetOptions, set_metadata
from rattlescan.extractors import ExtractorSpec, _normalize_result, list_extractors, run_extractors
from rattlescan.formatting import reports_csv, reports_json_text, reports_markdown
from rattlescan.models import ScanReport, Section
from rattlescan.scanner import scan_path
from rattlescan.timeline import collect_timeline, event_to_dict


def test_diff_reports_detects_changed_added_removed(sample_dir: Path) -> None:
    src = sample_dir / "doc.pdf"
    before = scan_path(src)
    set_metadata(src, SetOptions(tags={"title": "Changed Title", "subject": "New Subject"}))
    after = scan_path(src)

    diffs = diff_reports(before, after)
    by_label = {(d.section, d.label): d for d in diffs}
    assert by_label[("PDF Metadata", "Info: Title")].status == "changed"
    assert by_label[("PDF Metadata", "Info: Title")].right == "Changed Title"
    assert by_label[("PDF Metadata", "Info: Subject")].status == "added"

    set_metadata(src, SetOptions(remove_tags=["author"]))
    after_remove = scan_path(src)
    removed = diff_reports(after, after_remove)
    assert any(d.label == "Info: Author" and d.status == "removed" for d in removed)
    payload = diff_to_dict(diffs)
    assert all(set(entry) == {"section", "label", "status", "left", "right"} for entry in payload)


def test_same_file_has_no_diff(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "config.json")
    assert diff_reports(report, report) == []


def test_timeline_collects_macb_events_and_filters(tmp_path: Path) -> None:
    target = tmp_path / "event.txt"
    target.write_text("hello", encoding="utf-8")
    known = 1_650_000_000.0
    os.utime(target, (known - 100, known))

    events, errors = collect_timeline([tmp_path])
    assert errors == []
    kinds = {event.kind for event in events}
    assert {"mtime", "atime", "ctime"} <= kinds
    assert any(event.kind == "mtime" and abs(event.timestamp - known) < 1 for event in events)

    filtered, _ = collect_timeline([tmp_path], since=known - 1, until=known + 1)
    assert all(known - 1 <= event.timestamp <= known + 1 for event in filtered)
    assert any(event.kind == "mtime" for event in filtered)

    payload = event_to_dict(filtered[0])
    assert set(payload) == {"timestamp", "unix", "kind", "path", "size"}

    missing, missing_errors = collect_timeline([tmp_path / "nope"])
    assert missing == []
    assert missing_errors and "not found" in missing_errors[0]


def test_carve_finds_and_writes_embedded_objects(sample_dir: Path, tmp_path: Path) -> None:
    source = sample_dir / "composite.bin"
    items, errors = carve_file(source, dry_run=True)
    assert errors == []
    formats = [item.format_id for item in items]
    assert {"png", "jpeg", "pdf"} <= set(formats)
    assert all(item.output is None for item in items)

    output = tmp_path / "carved"
    written, errors = carve_file(source, output)
    assert errors == []
    assert len(written) == len(items)
    for item in written:
        assert item.output is not None
        extracted = Path(item.output)
        assert extracted.is_file()
        assert extracted.stat().st_size == item.size
        assert extracted.name.startswith(f"carved_{item.offset:08x}")
        assert item.bounded is True
    pdf_items = [item for item in written if item.format_id == "pdf"]
    assert pdf_items
    assert pdf_items[0].output is not None
    carved_pdf = Path(pdf_items[0].output).read_bytes()
    assert carved_pdf.startswith(b"%PDF-")
    assert carved_pdf.endswith(b"%%EOF")
    assert carved_pdf == (sample_dir / "doc.pdf").read_bytes().rstrip(b"\r\n")

    huge, errors = carve_file(source, max_size=4)
    assert any("exceeds max carve size" in error for error in errors)
    assert all(item.size <= 4 for item in huge if not item.bounded)


def test_carve_requires_existing_file_in_api(tmp_path: Path) -> None:
    missing = tmp_path / "missing.bin"
    try:
        carve_file(missing)
    except FileNotFoundError:
        pass
    else:  # pragma: no cover
        raise AssertionError("expected FileNotFoundError")


def test_doctor_reports_environment_and_caveats() -> None:
    section = doctor_section()
    labels = {item.label: item.value for item in section.items}
    assert labels["Rattlescan Version"]
    assert labels["Python"].startswith("3.")
    assert "Wipe Guarantee" in labels
    assert "SSD" in str(labels["Wipe Guarantee"]) or "SSDs" in str(labels["Wipe Guarantee"])
    wipe_item = next(item for item in section.items if item.label == "Wipe Guarantee")
    assert wipe_item.severity == "warning"


def test_extractor_registry_lists_builtins() -> None:
    names = {spec.name for spec in list_extractors(include_plugins=False)}
    assert {
        "filesystem",
        "filetype",
        "hashes",
        "entropy",
        "image",
        "pdf",
        "media",
        "office",
        "archive",
        "generic",
    } <= names
    assert all(isinstance(spec, ExtractorSpec) for spec in list_extractors(include_plugins=False))


def test_normalize_result_accepts_section_mapping_or_iterable() -> None:
    section = Section("X", [])
    assert _normalize_result("p", section) == [section]
    mapped = _normalize_result("p", {"A": 1, "B": "two"})
    assert mapped[0].name == "p"
    assert [item.label for item in mapped[0].items] == ["A", "B"]
    nested = _normalize_result("p", [section, {"C": 3}])
    assert [s.name for s in nested] == ["X", "p"]
    assert _normalize_result("p", None) == []


def test_plugin_entry_point_extractor_runs_only_when_enabled(sample_dir: Path, monkeypatch) -> None:
    import rattlescan.extractors as registry

    def plugin_extractor(path: Path, ctx):
        return Section("Plugin Metadata", []).add("Plugin Path", path.name)

    class FakeEntryPoint:
        name = "fake"
        value = "fake.module:extract"

        def load(self):
            return plugin_extractor

    original_registry = dict(registry._REGISTRY)
    original_loaded = registry._PLUGINS_LOADED
    monkeypatch.setattr(
        registry,
        "entry_points",
        lambda group: [FakeEntryPoint()] if group == "rattlescan.extractors" else [],
    )
    registry._PLUGINS_LOADED = False
    try:
        report = scan_path(sample_dir / "config.json", ScanOptions(plugins=True))
        assert report.get_section("Plugin Metadata") is not None
        assert report.errors == []

        registry._PLUGINS_LOADED = True  # already loaded as far as this process is concerned
        registry._REGISTRY.pop("plugin:fake", None)
        report = scan_path(sample_dir / "config.json", ScanOptions(plugins=False))
        assert report.get_section("Plugin Metadata") is None
    finally:
        registry._REGISTRY.clear()
        registry._REGISTRY.update(original_registry)
        registry._PLUGINS_LOADED = original_loaded


def test_plugin_errors_are_reported_not_raised(sample_dir: Path, monkeypatch) -> None:
    import rattlescan.extractors as registry

    def broken_plugin(path: Path, ctx):
        raise RuntimeError("plugin boom")

    class FakeEntryPoint:
        name = "broken"
        value = "fake:broken"

        def load(self):
            return broken_plugin

    original_registry = dict(registry._REGISTRY)
    original_loaded = registry._PLUGINS_LOADED
    monkeypatch.setattr(registry, "entry_points", lambda group: [FakeEntryPoint()])
    registry._PLUGINS_LOADED = False
    try:
        report = scan_path(sample_dir / "plain.txt", ScanOptions(plugins=True))
        assert any("plugin boom" in error for error in report.errors)
        assert report.get_section("plugin:broken (error)") is not None
    finally:
        registry._REGISTRY.clear()
        registry._REGISTRY.update(original_registry)
        registry._PLUGINS_LOADED = original_loaded


def test_formatting_serializers(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "photo.jpg")
    csv_text = reports_csv([report])
    assert csv_text.splitlines()[0] == "path,section,label,value,severity,detail"
    assert "image/jpeg" in csv_text

    markdown = reports_markdown([report])
    assert markdown.startswith("# photo.jpg")
    assert "## Image Metadata" in markdown
    assert "| Field | Value | Severity |" in markdown

    import json

    parsed = json.loads(reports_json_text([report]))
    assert parsed["sections"]
    assert parsed["path"].endswith("photo.jpg")


def test_scan_report_json_roundtrip(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "image.png")
    assert report.to_dict()["sections"]
    payload = ScanReport(path=report.path).to_dict()
    assert payload["tool"] == "rattlescan"
    assert payload["errors"] == []
    # Reports created by scanning expose section warnings as tuples.
    assert all(isinstance(name, str) for name, _ in report.warnings)


def test_run_extractors_populates_detection_first(tmp_path: Path) -> None:
    """Office/PDF extractors must not depend on registration order."""
    report = ScanReport(path=str(tmp_path / "x"))
    path = make_pdf(tmp_path / "x.pdf")
    from rattlescan.context import ScanContext

    ctx = ScanContext(options=ScanOptions())
    run_extractors(path, ctx, report)
    assert ctx.detection is not None
    assert report.get_section("PDF Metadata") is not None


def test_jpeg_and_pdf_are_recognized_by_extension(tmp_path: Path) -> None:
    jpeg = make_jpeg(tmp_path / "photo.JPEG")
    pdf = make_pdf(tmp_path / "doc.PDF")
    assert scan_path(jpeg).get_section("Image Metadata") is not None
    assert scan_path(pdf).get_section("PDF Metadata") is not None
