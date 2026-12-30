"""Secure wipe and manifest verification tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from rattlescan.manifest import (
    create_manifest,
    load_manifest,
    manifest_to_sha256sum,
    verify_manifest,
)
from rattlescan.wiper import WipeOptions, normalize_method, wipe_path


def test_wipe_file_zero_verify_removes_file(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_bytes(b"top secret data" * 100)
    expected_size = target.stat().st_size
    report = wipe_path(target, WipeOptions(method="zero", verify=True))
    assert report.errors == []
    assert report.bytes_wiped == expected_size
    assert not target.exists()
    assert len(report.outcomes) == 1
    outcome = report.outcomes[0]
    assert outcome.path == str(target)
    assert outcome.removed
    assert outcome.verified
    assert outcome.passes == 1
    assert report.dry_run is False


def test_wipe_dry_run_does_not_modify(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_bytes(b"keep me")
    report = wipe_path(target, WipeOptions(method="random", dry_run=True))
    assert report.dry_run
    assert report.errors == []
    assert target.read_bytes() == b"keep me"
    assert report.outcomes[0].notes == ["dry run"]


def test_wipe_symlink_never_touches_target(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_bytes(b"important")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    report = wipe_path(link, WipeOptions(method="zero"))
    assert report.errors == []
    assert not link.exists() and not link.is_symlink()
    assert target.read_bytes() == b"important"
    assert report.outcomes[0].removed
    assert "target untouched" in " ".join(report.outcomes[0].notes)


def test_wipe_recursive_directory(tmp_path: Path) -> None:
    root = tmp_path / "victim"
    (root / "nested").mkdir(parents=True)
    (root / "a.txt").write_bytes(b"a" * 100)
    (root / "nested" / "b.txt").write_bytes(b"b" * 200)
    report = wipe_path(root, WipeOptions(method="random", recursive=True, verify=True))
    assert report.errors == []
    assert not root.exists()
    assert report.dirs_removed >= 2
    assert report.bytes_wiped == 300


def test_wipe_refuses_directory_without_recursive(tmp_path: Path) -> None:
    root = tmp_path / "dir"
    root.mkdir()
    report = wipe_path(root, WipeOptions())
    assert report.errors
    assert root.exists()


def test_wipe_refuses_cwd_without_force(tmp_path: Path) -> None:
    root = tmp_path / "cwd"
    root.mkdir()
    (root / "file.txt").write_bytes(b"x")
    report = wipe_path(root, WipeOptions(recursive=True), cwd=root)
    assert report.errors
    assert "refusing" in report.errors[0]
    assert (root / "file.txt").exists()

    forced = wipe_path(root, WipeOptions(recursive=True, force=True), cwd=root)
    assert forced.errors == []
    assert not root.exists()


def test_wipe_refuses_device(tmp_path: Path) -> None:
    report = wipe_path(Path("/dev/null"), WipeOptions())
    assert report.errors
    assert "non-regular" in report.errors[0]


def test_wipe_method_normalization() -> None:
    assert normalize_method("Zero") == "zero"
    assert normalize_method("dod-5220-22-m") == "dod"
    assert normalize_method("gutmann") == "gutmann"
    with pytest.raises(ValueError):
        normalize_method("magic")


def test_wipe_dod_and_gutmann_pass_counts(tmp_path: Path) -> None:
    for method, passes in (("dod", 3), ("gutmann", 35), ("zero", 1)):
        target = tmp_path / f"{method}.bin"
        target.write_bytes(b"x" * 16)
        options = WipeOptions(method=method, verify=True)
        report = wipe_path(target, options)
        assert report.errors == []
        assert not target.exists()
        assert report.passes == passes


def test_manifest_create_verify_and_sha256sum(tmp_path: Path) -> None:
    root = tmp_path / "data"
    root.mkdir()
    one = root / "one.txt"
    one.write_text("one\n", encoding="utf-8")
    two = root / "two.txt"
    two.write_text("two\n", encoding="utf-8")

    manifest, errors = create_manifest([root], recursive=True, base_dir=root)
    assert errors == []
    assert {entry["path"] for entry in manifest["entries"]} == {"one.txt", "two.txt"}
    assert verify_manifest(manifest, manifest_dir=tmp_path).ok

    manifest_path = tmp_path / "manifest.json"
    import json

    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    loaded = load_manifest(manifest_path)
    assert verify_manifest(loaded, manifest_dir=manifest_path.parent).ok

    # sha256sum compatible manifest relative to its own directory
    root_manifest = root / "SHA256SUMS"
    root_manifest.write_text(manifest_to_sha256sum(manifest), encoding="utf-8")
    loaded_sums = load_manifest(root_manifest)
    assert verify_manifest(loaded_sums, manifest_dir=root_manifest.parent).ok

    one.write_text("tampered\n", encoding="utf-8")
    result = verify_manifest(loaded_sums, manifest_dir=root_manifest.parent)
    assert not result.ok
    assert result.modified
    assert "one.txt" in result.modified[0]

    two.unlink()
    result = verify_manifest(loaded_sums, manifest_dir=root_manifest.parent)
    assert not result.ok
    assert "two.txt" in result.missing


def test_manifest_detects_mtime_only_change(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"
    target.write_text("same", encoding="utf-8")
    manifest, errors = create_manifest([target], base_dir=tmp_path)
    assert errors == []
    os.utime(target, (1_600_000_000, 1_600_000_000))
    result = verify_manifest(manifest)
    assert result.ok
    assert result.mtime_changed == ["file.txt"]


def test_gutmann_sequence_is_canonical_and_passes_are_validated(tmp_path: Path) -> None:
    from rattlescan.wiper import _gutmann_patterns, _pattern_passes

    patterns = _gutmann_patterns()
    assert len(patterns) == 35
    assert patterns[:4] == [None] * 4
    assert patterns[-4:] == [None] * 4
    fixed = patterns[4:-4]
    assert len(fixed) == 27
    assert all(isinstance(pattern, bytes) and len(pattern) == 3 for pattern in fixed)
    assert fixed[0] == b"\x55" * 3
    assert fixed[-1] == b"\xdb\x6d\xb6"

    assert _pattern_passes("zero", 3)[0] == [b"\x00"] * 3
    with pytest.raises(ValueError, match="positive"):
        _pattern_passes("zero", 0)
    with pytest.raises(ValueError, match="random and zero"):
        _pattern_passes("dod", 2)

    target = tmp_path / "x.bin"
    target.write_bytes(b"x")
    with pytest.raises(ValueError, match="random and zero"):
        wipe_path(target, WipeOptions(method="dod", passes=2))
    assert target.exists()
