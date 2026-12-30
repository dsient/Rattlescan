"""Extractor and analysis tests using synthetic fixtures."""

from __future__ import annotations

import os
from pathlib import Path

from rattlescan.context import ScanOptions
from rattlescan.scanner import scan_path


def _labels(report) -> dict[str, object]:
    return {item.label: item.value for _, item in report.items}


def _section_labels(report, name: str) -> dict[str, object]:
    section = report.get_section(name)
    assert section is not None, f"missing section {name!r}"
    return {item.label: item.value for item in section.items}


def test_scan_common_formats_have_no_extractor_errors(sample_dir: Path) -> None:
    for name in (
        "photo.jpg",
        "image.png",
        "doc.pdf",
        "sound.wav",
        "doc.docx",
        "doc.odt",
        "book.epub",
        "archive.zip",
        "data.db",
        "config.json",
        "page.html",
        "notes.md",
        "pic.svg",
        "fake.jpg",
        "blob.bin",
        "plain.txt",
        "plain.txt.gz",
        "arc.tar",
        "composite.bin",
    ):
        report = scan_path(sample_dir / name)
        assert report.sections, name
        assert report.errors == [], f"{name}: {report.errors}"
        assert report.get_section("Filesystem Metadata") is not None
        assert report.get_section("File Type Identification") is not None
        assert report.get_section("Cryptographic Hashes") is not None
        assert report.get_section("Entropy Analysis") is not None


def test_jpeg_metadata_includes_exif_and_orientation(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "photo.jpg")
    image = _section_labels(report, "Image Metadata")
    assert image["Format"] == "JPEG"
    assert image["EXIF: Make"] == "TestMake"
    assert image["EXIF: Orientation"] == 6
    assert "rotated 90° clockwise" in str(image["Orientation Meaning"])
    assert image.get("Comment") == "secret comment"


def test_png_and_svg_metadata(sample_dir: Path) -> None:
    png = _section_labels(scan_path(sample_dir / "image.png"), "Image Metadata")
    assert png["Format"] == "PNG"
    assert png.get("PNG Text: Author") == "Alice"
    assert png.get("PNG Text: Software") == "TestTool"
    svg = _section_labels(scan_path(sample_dir / "pic.svg"), "Image Metadata")
    assert svg["Format"] == "SVG (XML vector image)"
    assert svg["Embedded Scripts"] == "1 <script> element(s) present"


def test_pdf_metadata_and_extension_mismatch(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "doc.pdf")
    pdf = _section_labels(report, "PDF Metadata")
    assert pdf["Info: Title"] == "Secret Doc"
    assert pdf["Info: Author"] == "Alice"
    assert pdf["Info: Producer"] == "TestProducer"
    assert pdf["Pages"] == 1
    fake = scan_path(sample_dir / "fake.jpg")
    filetype = _section_labels(fake, "File Type Identification")
    assert filetype["MIME Type"] == "application/pdf"
    assert "Extension Mismatch" in filetype
    assert "application/pdf" in str(filetype["Extension Mismatch"])


def test_office_documents_extract_metadata_and_warnings(sample_dir: Path) -> None:
    docx = scan_path(sample_dir / "doc.docx")
    office = _section_labels(docx, "Office Document Metadata")
    assert office["Author"] == "Alice"
    assert office["Title"] == "Secret Title"
    assert office["Last Modified By"] == "Bob"
    assert office["Application"] == "Microsoft Word"
    assert "macro project" in str(office["VBA Macros"])
    assert "http://example.invalid/leak" in str(office["External Relationships"])

    odt = _section_labels(scan_path(sample_dir / "doc.odt"), "Office Document Metadata")
    assert odt["Document Kind"] == "ODF-TEXT"
    assert odt["Title"] == "ODF Title"
    assert odt["Generator"] == "LibreOffice"

    epub = _section_labels(scan_path(sample_dir / "book.epub"), "Office Document Metadata")
    assert epub["EPUB Title"] == "Book Title"
    assert epub["EPUB Author"] == "Alice"
    assert epub["EPUB Identifier"] == "urn:uuid:1234"


def test_archive_metadata_detects_traversal_and_comments(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "archive.zip")
    archive = _section_labels(report, "Archive Metadata")
    assert archive["Unsafe Entry Paths"].startswith("1 path traversal")  # type: ignore[union-attr]
    assert archive["Archive Comment"] == "archive comment"

    tar_report = scan_path(sample_dir / "arc.tar")
    tar = _section_labels(tar_report, "Archive Metadata")
    assert tar["Entries"] == "1 file(s), 0 directory(ies)"
    assert tar["Earliest Entry Time"]

    gz = _section_labels(scan_path(sample_dir / "plain.txt.gz"), "Archive Metadata")
    assert gz["Compression Method"] == "deflate"
    assert "valid" in str(gz["Gzip Stream"])


def test_database_metadata(sample_dir: Path) -> None:
    db = _section_labels(scan_path(sample_dir / "data.db"), "SQLite Database Metadata")
    assert db["Page Size"] == 4096
    assert db["Tables"] == "users"
    assert db["Schema Objects"] == "1 table(s)"


def test_text_structured_data_analysis(sample_dir: Path) -> None:
    json_data = _section_labels(scan_path(sample_dir / "config.json"), "Text & Structured Data")
    assert json_data["JSON Validity"] == "valid"
    assert json_data["JSON Root"] == "object"
    assert "name" in str(json_data["JSON Keys"])

    html = _section_labels(scan_path(sample_dir / "page.html"), "Text & Structured Data")
    assert html["HTML Title"] == "Page"
    assert html["HTML Meta: author"] == "Alice"
    assert html["HTML Scripts"] == 1
    assert html["HTML Forms"] == 1

    markdown = _section_labels(scan_path(sample_dir / "notes.md"), "Text & Structured Data")
    assert markdown["Front Matter"] == "2 line(s)"
    assert "title" in str(markdown["Front Matter Keys"])


def test_media_metadata(sample_dir: Path) -> None:
    report = scan_path(sample_dir / "sound.wav")
    media = _section_labels(report, "Audio/Video Metadata")
    assert media["Sample Rate"] == "8,000 Hz"
    assert media["Tag: TIT2"] == "Hello"
    assert media["Tag: TPE1"] == "Alice"


def test_deep_analysis_strings_indicators_and_embedded(sample_dir: Path) -> None:
    secret = sample_dir / "leak.txt"
    secret.write_text(
        "contact alice@example.com https://example.com/path AKIAIOSFODNN7EXAMPLE\n",
        encoding="utf-8",
    )
    report = scan_path(secret, ScanOptions(deep=True))
    strings = report.get_section("Strings")
    assert strings is not None
    values = [str(item.value) for item in strings.items]
    assert any("alice@example.com" in value for value in values)
    indicators = report.get_section("Indicators")
    assert indicators is not None
    indicator_values = " ".join(str(item.value) for item in indicators.items)
    assert "alice@example.com" in indicator_values
    assert "https://example.com/path" in indicator_values

    composite = scan_path(sample_dir / "composite.bin", ScanOptions(deep=True))
    generic = composite.get_section("Generic Binary Analysis")
    assert generic is not None
    labels = {item.label for item in generic.items}
    assert any(label.startswith("Embedded @") for label in labels)


def test_jar_and_apk_zip_metadata(tmp_path: Path) -> None:
    import zipfile

    jar = tmp_path / "library.jar"
    with zipfile.ZipFile(jar, "w") as archive:
        archive.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        archive.writestr("com/example/Main.class", b"fake class")
    jar_report = scan_path(jar)
    archive_section = _section_labels(jar_report, "Archive Metadata")
    assert archive_section["Entries"] == "2 file(s), 0 directory(ies)"
    assert "Entry: META-INF/MANIFEST.MF" in archive_section

    apk = tmp_path / "app.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", b"binary xml")
        archive.writestr("classes.dex", b"dex")
        archive.writestr("classes2.dex", b"dex2")
        archive.writestr("lib/arm64-v8a/libfoo.so", b"elf")
        archive.writestr("META-INF/CERT.RSA", b"sig")
    apk_section = _section_labels(scan_path(apk), "Archive Metadata")
    assert apk_section["Android DEX Files"] == 2
    assert apk_section["Native Libraries ABIs"] == "arm64-v8a"
    assert str(apk_section["APK Signature Files"]) == "1 present"
    assert apk_section["AndroidManifest"] == "present (binary XML)"


def test_scan_non_regular_paths_is_safe(sample_dir: Path, tmp_path: Path) -> None:
    directory_report = scan_path(sample_dir)
    assert directory_report.get_section("Content Analysis") is not None
    assert (
        directory_report.get_section("Content Analysis")
        .items[0]
        .value.startswith("skipped (directory")
    )

    broken = tmp_path / "broken"
    broken.symlink_to(tmp_path / "missing-target")
    broken_report = scan_path(broken)
    assert (
        broken_report.get_section("Content Analysis")
        .items[0]
        .value.startswith("skipped (broken symlink")
    )
    assert any(
        "broken symlink" in item.value
        for item in broken_report.get_section("Filesystem Metadata").items
    )

    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    fifo_report = scan_path(fifo)
    assert (
        fifo_report.get_section("Content Analysis")
        .items[0]
        .value.startswith("skipped (not a regular file")
    )
    assert fifo_report.get_section("File Type Identification") is None


def test_executable_analysis_elf(tmp_path: Path) -> None:
    elf = Path("/bin/ls")
    if not elf.is_file():
        import pytest

        pytest.skip("/bin/ls not available")
    report = scan_path(elf)
    exe = report.get_section("Executable Metadata")
    assert exe is not None
    labels = {item.label: item.value for item in exe.items}
    assert labels["Format"] == "ELF"
    assert labels["Class"] in {"64-bit", "32-bit"}
    assert "Architecture" in labels


def test_hashes_and_entropy_match_known_values(tmp_path: Path) -> None:
    import hashlib

    target = tmp_path / "abc.txt"
    target.write_bytes(b"abc")
    report = scan_path(target, ScanOptions(hash_algorithms=("sha256", "md5")))
    hashes = _section_labels(report, "Cryptographic Hashes")
    assert hashes["SHA-256"] == hashlib.sha256(b"abc").hexdigest()
    assert hashes["MD5"] == hashlib.md5(b"abc", usedforsecurity=False).hexdigest()
    entropy = _section_labels(report, "Entropy Analysis")
    assert entropy["Sample Scope"] == "entire file (3 bytes)"
    assert "bits/byte" in str(entropy["Entropy"])


def test_hashes_partial_mode_marks_scope(tmp_path: Path) -> None:
    target = tmp_path / "large.bin"
    target.write_bytes(b"A" * 200)
    report = scan_path(target, ScanOptions(hash_algorithms=("sha256",), hash_bytes=100))
    section = report.get_section("Cryptographic Hashes")
    assert section is not None
    labels = {item.label: item.value for item in section.items}
    assert "first 100" in str(labels["Hashing Scope"])
    assert labels["SHA-256"] == __import__("hashlib").sha256(b"A" * 100).hexdigest()


def test_manifest_metadata_roundtrip_compat(sample_dir: Path, tmp_path: Path) -> None:
    import json as json_mod

    from rattlescan.manifest import create_manifest, verify_manifest

    manifest, errors = create_manifest([sample_dir / "config.json"], base_dir=sample_dir)
    assert errors == []
    data = json_mod.loads(json_mod.dumps(manifest))
    result = verify_manifest(data)
    assert result.ok
    assert result.checked == 1
    target = sample_dir / "config.json"
    target.write_text('{"changed": true}', encoding="utf-8")
    result = verify_manifest(data)
    assert not result.ok
    assert result.modified
