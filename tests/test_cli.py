"""CLI integration tests (invoking the argument parser and main())."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import make_jpeg, make_pdf, make_zip
from rattlescan.cli import main


def _json(capsys) -> object:
    captured = capsys.readouterr()
    return json.loads(captured.out)


def test_bare_file_path_scans_for_backwards_compatibility(sample_dir: Path, capsys) -> None:
    code = main([str(sample_dir / "photo.jpg"), "--json"])
    assert code == 0
    payload = _json(capsys)
    assert payload["path"].endswith("photo.jpg")
    assert any(section["name"] == "Image Metadata" for section in payload["sections"])


def test_version_and_help_flags(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    else:  # pragma: no cover
        raise AssertionError("--version should exit")
    out = capsys.readouterr().out
    assert "rattlescan 2.2.1" in out

    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    assert "scan" in out and "wipe" in out


def test_scan_no_args_returns_usage_error(capsys) -> None:
    assert main(["scan"]) == 2
    assert "no input paths" in capsys.readouterr().err


def test_scan_single_and_multiple_json(sample_dir: Path, capsys) -> None:
    code = main(["scan", str(sample_dir / "config.json"), "--json"])
    assert code == 0
    single = _json(capsys)
    assert single["path"].endswith("config.json")

    code = main(["scan", str(sample_dir / "config.json"), str(sample_dir / "notes.md"), "--json"])
    assert code == 0
    payload = _json(capsys)
    assert len(payload["reports"]) == 2
    assert payload["errors"] == []

    code = main(["scan", str(sample_dir / "does-not-exist"), "--json"])
    assert code == 1
    payload = _json(capsys)
    assert payload["errors"] and "not found" in payload["errors"][0]


def test_scan_directory_requires_recursive(sample_dir: Path, capsys) -> None:
    assert main(["scan", str(sample_dir), "--json"]) == 1
    payload = _json(capsys)
    assert any("use --recursive" in error for error in payload["errors"])

    code = main(["scan", str(sample_dir / "sub"), "--recursive", "--json"])
    assert code == 0
    payload = _json(capsys)
    reports = payload.get("reports", [payload])
    assert len(reports) == 1
    assert reports[0]["path"].endswith("inner.txt")


def test_scan_csv_markdown_summary_and_output_file(
    sample_dir: Path, tmp_path: Path, capsys
) -> None:
    target = sample_dir / "config.json"
    assert main(["scan", str(target), "--csv"]) == 0
    csv_out = capsys.readouterr().out
    assert csv_out.startswith("path,section,label,value,severity,detail")

    md_path = tmp_path / "report.md"
    assert main(["scan", str(target), "--markdown", "-o", str(md_path)]) == 0
    assert md_path.read_text(encoding="utf-8").startswith("# config.json")

    assert main(["scan", str(target), "--summary", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "Rattlescan Summary" in out

    assert main(["scan", str(target), "--json", "--summary"]) == 0
    payload = _json(capsys)
    assert "reports" in payload


def test_scan_deep_strings_indicators_and_options(tmp_path: Path, capsys) -> None:
    target = tmp_path / "leak.txt"
    target.write_text("mail bob@example.com key AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8")
    code = main(
        [
            "scan",
            str(target),
            "--deep",
            "--strings",
            "5",
            "--hash",
            "sha256",
            "--hash-bytes",
            "10",
            "--entropy-blocks",
            "2",
            "--no-external-tools",
            "--no-plugins",
            "--json",
        ]
    )
    assert code == 0
    payload = _json(capsys)
    names = {section["name"] for section in payload["sections"]}
    assert {"Strings", "Indicators", "Generic Binary Analysis"} <= names
    labels = {item["label"] for section in payload["sections"] for item in section["items"]}
    assert "Hashing Scope" in labels


def test_strip_dry_run_json_and_actual_output(tmp_path: Path, capsys) -> None:
    src = make_jpeg(tmp_path / "photo.jpg")
    code = main(["strip", str(src), "--dry-run", "--json"])
    assert code == 0
    payload = _json(capsys)
    assert payload["results"][0]["success"] is True
    assert "dry run" in payload["results"][0]["message"]

    dst = tmp_path / "out" / "clean.jpg"
    code = main(["strip", str(src), "-o", str(dst), "--json"])
    assert code == 0
    payload = _json(capsys)
    assert payload["results"][0]["success"] is True
    assert payload["results"][0]["destination"] == str(dst)
    assert dst.is_file()

    in_place = make_jpeg(tmp_path / "inplace.jpg")
    code = main(["strip", str(in_place), "--in-place", "--no-color"])
    assert code == 0
    assert "OK" in capsys.readouterr().out

    output_dir = tmp_path / "cleaned"
    png_like = tmp_path / "doc.pdf"
    make_pdf(png_like)
    code = main(["strip", str(src), str(png_like), "--output-dir", str(output_dir), "--json"])
    assert code == 0
    payload = _json(capsys)
    assert len(payload["results"]) == 2
    assert all(Path(entry["destination"]).is_file() for entry in payload["results"])


def test_strip_unsupported_and_missing_paths(tmp_path: Path, capsys) -> None:
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"plain unknown content")
    assert main(["strip", str(blob), "--json"]) == 1
    payload = _json(capsys)
    assert payload["results"][0]["success"] is False

    assert main(["strip", str(tmp_path / "missing.jpg"), "--json"]) == 1
    payload = _json(capsys)
    assert payload["errors"]


def test_strip_output_and_output_dir_conflict(sample_dir: Path, tmp_path: Path, capsys) -> None:
    code = main(
        [
            "strip",
            str(sample_dir / "photo.jpg"),
            "-o",
            str(tmp_path / "one.jpg"),
            "--output-dir",
            str(tmp_path / "dir"),
            "--json",
        ]
    )
    assert code == 1
    payload = _json(capsys)
    assert any("not both" in error for error in payload["errors"])


def test_set_filesystem_metadata_json_and_errors(tmp_path: Path, capsys) -> None:
    target = tmp_path / "file.txt"
    target.write_text("hello", encoding="utf-8")

    assert main(["set", str(target)]) == 2
    assert "nothing to change" in capsys.readouterr().err

    assert main(["set", str(target), "--gps", "bad"]) == 2
    assert "--gps" in capsys.readouterr().err

    assert main(["set", str(target), "--chmod", "not-octal"]) == 2
    assert "--chmod" in capsys.readouterr().err

    assert main(["set", str(target), "--mtime", "not-a-date"]) == 2
    assert "timestamp" in capsys.readouterr().err

    assert main(["set", str(target), "--xattr", "noequals"]) == 2
    assert "xattr" in capsys.readouterr().err or "KEY=VALUE" in capsys.readouterr().err

    code = main(
        [
            "set",
            str(target),
            "--mtime",
            "@1600000000",
            "--chmod",
            "0600",
            "--dry-run",
            "--json",
        ]
    )
    assert code == 0
    payload = _json(capsys)
    assert payload["results"][0]["success"] is True
    assert "dry run" in payload["results"][0]["changes"][0]

    code = main(["set", str(target), "--mtime", "@1600000000", "--chmod", "0600", "--json"])
    assert code == 0
    payload = _json(capsys)
    assert payload["results"][0]["success"] is True
    assert int(target.stat().st_mtime) == 1_600_000_000
    assert target.stat().st_mode & 0o777 == 0o600


def test_set_embedded_tags_exif_and_gps(sample_dir: Path, tmp_path: Path, capsys) -> None:
    pdf = tmp_path / "doc.pdf"
    make_pdf(pdf)
    code = main(["set", str(pdf), "--tag", "title=Edited", "--tag", "author=Bob", "--json"])
    assert code == 0
    assert _json(capsys)["results"][0]["success"] is True
    scan = main(["scan", str(pdf), "--json"])
    assert scan == 0
    payload = _json(capsys)
    pdf_section = next(s for s in payload["sections"] if s["name"] == "PDF Metadata")
    labels = {item["label"]: item["value"] for item in pdf_section["items"]}
    assert labels["Info: Title"] == "Edited"
    assert labels["Info: Author"] == "Bob"

    photo = make_jpeg(tmp_path / "photo.jpg")
    code = main(
        [
            "set",
            str(photo),
            "--exif",
            "Make=MyCam",
            "--exif",
            "Artist=Alice",
            "--gps",
            "37.7749,-122.4194",
            "--json",
        ]
    )
    assert code == 0
    changes = _json(capsys)["results"][0]["changes"]
    assert any("EXIF Make" in change for change in changes)
    assert any("GPS" in change for change in changes)
    assert main(["scan", str(photo), "--json"]) == 0
    payload = _json(capsys)
    image = next(s for s in payload["sections"] if s["name"] == "Image Metadata")
    items = {item["label"]: item["value"] for item in image["items"]}
    assert items["EXIF: Make"] == "MyCam"
    assert items["GPS Coordinates"] == "37.774900, -122.419400"

    assert main(["set", str(photo), "--remove-exif", "Artist", "--json"]) == 0
    capsys.readouterr()


def test_set_reports_failures_for_unsupported_files(tmp_path: Path, capsys) -> None:
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"unknown")
    code = main(["set", str(blob), "--tag", "title=x", "--json"])
    assert code == 1
    payload = _json(capsys)
    assert payload["results"][0]["success"] is False
    assert "no embedded metadata editor" in payload["results"][0]["error"]


def test_wipe_cli_dry_run_refusal_and_confirmed(tmp_path: Path, capsys) -> None:
    target = tmp_path / "secret.txt"
    target.write_bytes(b"secret data")

    assert main(["wipe", str(target), "--dry-run", "--json"]) == 0
    payload = _json(capsys)
    assert payload["dry_run"] is True
    assert payload["bytes_wiped"] == len(b"secret data")
    assert target.exists()

    assert main(["wipe", str(target), "--json"]) == 2
    assert "refusing" in capsys.readouterr().err
    assert target.exists()

    assert main(["wipe", str(target), "--method", "zero", "--verify", "--yes", "--json"]) == 0
    payload = _json(capsys)
    assert payload["outcomes"][0]["verified"] is True
    assert payload["outcomes"][0]["removed"] is True
    assert not target.exists()

    assert main(["wipe", str(target), "--method", "bogus", "--yes"]) == 2
    assert "unknown wipe method" in capsys.readouterr().err


def test_wipe_cli_recursive_directory(tmp_path: Path, capsys) -> None:
    root = tmp_path / "victim"
    (root / "nested").mkdir(parents=True)
    (root / "a.txt").write_bytes(b"a")
    (root / "nested" / "b.txt").write_bytes(b"bb")
    code = main(["wipe", str(root), "--recursive", "--method", "random", "--yes", "--json"])
    assert code == 0
    payload = _json(capsys)
    assert payload["dirs_removed"] == 2
    assert payload["bytes_wiped"] == 3
    assert not root.exists()


def test_manifest_verify_cli_roundtrip(tmp_path: Path, capsys) -> None:
    root = tmp_path / "data"
    root.mkdir()
    (root / "one.txt").write_text("one\n", encoding="utf-8")
    (root / "two.txt").write_text("two\n", encoding="utf-8")
    manifest = tmp_path / "manifest.json"

    code = main(["manifest", str(root), "--recursive", "--base", str(root), "-o", str(manifest)])
    assert code == 0
    payload = json.loads(manifest.read_text(encoding="utf-8"))
    assert len(payload["entries"]) == 2

    assert main(["verify", str(manifest), "--json"]) == 0
    assert _json(capsys)["ok"] is True

    (root / "one.txt").write_text("tampered\n", encoding="utf-8")
    assert main(["verify", str(manifest), "--json"]) == 1
    payload = _json(capsys)
    assert payload["ok"] is False
    assert payload["modified"]

    sums = tmp_path / "SHA256SUMS"
    (root / "one.txt").write_text("one\n", encoding="utf-8")
    assert (
        main(
            [
                "manifest",
                str(root),
                "--recursive",
                "--base",
                str(root),
                "--format",
                "sha256sum",
                "-o",
                str(sums),
            ]
        )
        == 0
    )
    text = sums.read_text(encoding="utf-8")
    assert "  one.txt" in text
    assert main(["verify", str(sums), "--base", str(root), "--json"]) == 0
    assert _json(capsys)["ok"] is True

    assert main(["verify", str(tmp_path / "missing.json"), "--json"]) == 2
    assert "manifest not found" in capsys.readouterr().err


def test_compare_cli_json_and_markdown(tmp_path: Path, capsys) -> None:
    left = make_jpeg(tmp_path / "left.jpg")
    right = make_jpeg(tmp_path / "right.jpg", orientation=3)
    assert main(["compare", str(left), str(right), "--json"]) == 0
    payload = _json(capsys)
    labels = {entry["label"] for entry in payload["differences"]}
    assert "EXIF: Orientation" in labels

    out = tmp_path / "diff.md"
    assert main(["compare", str(left), str(right), "--markdown", "-o", str(out)]) == 0
    assert "| Section | Field | Status |" in out.read_text(encoding="utf-8")

    assert main(["compare", str(tmp_path / "missing.jpg"), str(right), "--json"]) == 1
    payload = _json(capsys)
    assert payload["errors"]


def test_timeline_cli_json_and_validation(tmp_path: Path, capsys) -> None:
    target = tmp_path / "t.txt"
    target.write_text("x", encoding="utf-8")
    assert main(["timeline", str(target), "--json"]) == 0
    payload = _json(capsys)
    assert payload["events"]

    assert main(["timeline", str(target), "--since", "not-a-time", "--json"]) == 2
    assert "timestamp" in capsys.readouterr().err

    assert main(["timeline", str(target), "--since", "@2000", "--until", "@1000", "--json"]) == 2
    assert "--since" in capsys.readouterr().err

    assert main(["timeline", str(tmp_path / "missing"), "--json"]) == 1
    payload = _json(capsys)
    assert payload["errors"]


def test_carve_cli_dry_run_and_output(sample_dir: Path, tmp_path: Path, capsys) -> None:
    source = sample_dir / "composite.bin"
    assert main(["carve", str(source), "--dry-run", "--json"]) == 0
    payload = _json(capsys)
    assert payload["items"]
    assert all(item["output"] is None for item in payload["items"])

    out = tmp_path / "carved"
    assert main(["carve", str(source), "-o", str(out), "--json"]) == 0
    payload = _json(capsys)
    assert all(Path(item["output"]).is_file() for item in payload["items"])

    assert main(["carve", str(tmp_path / "missing.bin"), "--json"]) == 2
    assert "file not found" in capsys.readouterr().err


def test_doctor_and_extractors_cli(capsys) -> None:
    assert main(["doctor", "--json"]) == 0
    payload = _json(capsys)
    assert payload["name"] == "Rattlescan Environment"
    assert any(item["label"] == "Wipe Guarantee" for item in payload["items"])

    assert main(["extractors", "--json", "--no-plugins"]) == 0
    specs = _json(capsys)
    assert any(spec["name"] == "office" for spec in specs)


def test_strip_embedded_removes_trailing_data(tmp_path: Path, capsys) -> None:
    src = make_zip(tmp_path / "archive.zip")
    src.write_bytes(src.read_bytes() + b"appended payload")
    dst = tmp_path / "clean.zip"
    assert main(["strip", str(src), "-o", str(dst), "--strip-embedded", "--json"]) == 0
    capsys.readouterr()
    assert "appended payload" not in dst.read_bytes().decode("latin-1", errors="ignore")


def test_module_entrypoint_subprocess(tmp_path: Path) -> None:
    target = tmp_path / "hello.txt"
    target.write_text("hello\n", encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, "-m", "rattlescan", str(target), "--json"],
        capture_output=True,
        text=True,
        timeout=30,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
    )
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["path"].endswith("hello.txt")


def test_scan_rejects_invalid_numeric_options(tmp_path: Path, capsys) -> None:
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")
    for flag in (
        "--entropy-blocks 0",
        "--max-entries 0",
        "--max-analysis-bytes -1",
        "--strings-min 0",
        "--strings-bytes 0",
        "--strings 0",
        "--hash-bytes -1",
    ):
        name, value = flag.split()
        code = main(["scan", str(target), name, value, "--json"])
        assert code == 2, flag
        assert "Error" in capsys.readouterr().err


def test_strip_rejects_conflicting_modes_and_handles_bad_dry_run(tmp_path: Path, capsys) -> None:
    src = make_jpeg(tmp_path / "photo.jpg")
    code = main(
        [
            "strip",
            str(src),
            "--in-place",
            "-o",
            str(tmp_path / "out.jpg"),
            "--json",
        ]
    )
    assert code == 1
    payload = _json(capsys)
    assert any("not both" in error for error in payload["errors"])

    broken = tmp_path / "broken.jpg"
    broken.symlink_to(tmp_path / "missing-target.jpg")
    code = main(["strip", str(broken), "--dry-run", "--json"])
    assert code == 1
    payload = _json(capsys)
    assert payload["results"][0]["success"] is False
    assert "not a regular file" in payload["results"][0]["message"]


def test_wipe_rejects_invalid_passes(tmp_path: Path, capsys) -> None:
    target = tmp_path / "secret.txt"
    target.write_bytes(b"do not touch")
    assert main(["wipe", str(target), "--method", "zero", "--passes", "0", "--dry-run"]) == 2
    assert "positive" in capsys.readouterr().err
    assert main(["wipe", str(target), "--method", "dod", "--passes", "2", "--dry-run"]) == 2
    assert "random and zero" in capsys.readouterr().err
    assert target.read_bytes() == b"do not touch"


def test_set_dry_run_refuses_symlink_and_carve_validates_limits(tmp_path: Path, capsys) -> None:
    real = tmp_path / "real.txt"
    real.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    assert main(["set", str(link), "--chmod", "0600", "--dry-run", "--json"]) == 1
    payload = _json(capsys)
    assert payload["results"][0]["success"] is False
    assert "symlink" in payload["results"][0]["error"]

    assert main(["carve", str(real), "--max-items", "0"]) == 2
    assert "--max-items" in capsys.readouterr().err
    assert main(["carve", str(real), "--max-size", "0"]) == 2
    assert "--max-size" in capsys.readouterr().err


def test_timeline_output_file_without_json(tmp_path: Path, capsys) -> None:
    target = tmp_path / "t.txt"
    target.write_text("x", encoding="utf-8")
    out = tmp_path / "timeline.txt"
    assert main(["timeline", str(target), "-o", str(out), "--no-color"]) == 0
    assert "Filesystem Timeline" in out.read_text(encoding="utf-8")


def test_compare_output_file_without_json(tmp_path: Path, capsys) -> None:
    left = make_jpeg(tmp_path / "left.jpg")
    right = make_jpeg(tmp_path / "right.jpg", orientation=3)
    out = tmp_path / "diff.txt"
    assert main(["compare", str(left), str(right), "-o", str(out), "--no-color"]) == 0
    assert "Metadata Differences" in out.read_text(encoding="utf-8")


def test_scan_rejects_unknown_hash_algorithm(tmp_path: Path, capsys) -> None:
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")
    assert main(["scan", str(target), "--hash", "not-a-real-hash", "--json"]) == 2
    assert "unsupported hash algorithm" in capsys.readouterr().err


def test_strip_dry_run_rejects_unsupported_and_sqlite(tmp_path: Path, capsys) -> None:
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"plain unknown content")
    assert main(["strip", str(blob), "--dry-run", "--json"]) == 1
    payload = _json(capsys)
    assert payload["results"][0]["success"] is False
    assert "no embedded metadata cleaner" in payload["results"][0]["message"]

    import sqlite3

    db = tmp_path / "data.db"
    connection = sqlite3.connect(db)
    connection.execute("CREATE TABLE t(x INTEGER)")
    connection.commit()
    connection.close()
    assert main(["strip", str(db), "--json"]) == 1
    payload = _json(capsys)
    assert "SQLite" in payload["results"][0]["message"]


def test_non_finite_timestamps_are_rejected(tmp_path: Path, capsys) -> None:
    target = tmp_path / "file.txt"
    target.write_text("x", encoding="utf-8")
    assert main(["set", str(target), "--mtime", "@nan"]) == 2
    assert "finite" in capsys.readouterr().err
    assert main(["timeline", str(target), "--since", "@inf"]) == 2
    assert "finite" in capsys.readouterr().err
