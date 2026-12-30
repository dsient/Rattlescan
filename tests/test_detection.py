"""Detection and file type identification tests."""

from __future__ import annotations

from pathlib import Path

from conftest import make_docx, make_jpeg, make_odt, make_pdf, make_zip
from rattlescan.detection import check_extension, detect_file, sniff_builtin


def test_builtin_signatures_identify_common_formats(sample_dir: Path) -> None:
    jpeg = sniff_builtin(sample_dir / "photo.jpg")
    assert jpeg is not None
    assert (jpeg.format_id, jpeg.family, jpeg.mime) == ("jpeg", "image", "image/jpeg")

    pdf = sniff_builtin(sample_dir / "doc.pdf")
    assert pdf is not None
    assert (pdf.format_id, pdf.family) == ("pdf", "pdf")

    assert sniff_builtin(sample_dir / "archive.zip").format_id == "zip"  # type: ignore[union-attr]
    assert sniff_builtin(sample_dir / "data.db").format_id == "sqlite"  # type: ignore[union-attr]
    assert sniff_builtin(sample_dir / "plain.txt.gz").format_id == "gzip"  # type: ignore[union-attr]


def test_zip_containers_are_probed_without_extensions(tmp_path: Path) -> None:
    docx = make_docx(tmp_path / "renamed.bin")
    guess = sniff_builtin(docx)
    assert guess is not None
    # make_docx contains a vbaProject.bin, so it is classified macro-enabled.
    assert guess.format_id == "docm"
    assert guess.family == "document"

    odt = make_odt(tmp_path / "document.dat")
    odt_guess = sniff_builtin(odt)
    assert odt_guess is not None
    assert odt_guess.format_id == "odf-text"
    assert odt_guess.mime == "application/vnd.oasis.opendocument.text"

    plain = make_zip(tmp_path / "not-really.docx")
    assert sniff_builtin(plain).format_id == "zip"  # type: ignore[union-attr]


def test_content_detection_catches_extension_mismatch(tmp_path: Path) -> None:
    fake = make_pdf(tmp_path / "fake.jpg")
    detection = detect_file(fake)
    assert detection.mime == "application/pdf"
    assert detection.family == "pdf"
    assert detection.extension_matches is False
    assert ".pdf" in detection.expected_extensions

    real = make_jpeg(tmp_path / "real.jpg")
    real_detection = detect_file(real)
    assert real_detection.extension_matches is True


def test_check_extension_rules() -> None:
    matches, expected = check_extension("application/pdf", "pdf", Path("doc.pdf"))
    assert matches is True
    assert ".pdf" in expected
    matches, _ = check_extension("application/pdf", "pdf", Path("doc.jpg"))
    assert matches is False
    matches, _ = check_extension("application/x-elf", "executable", Path("binary"))
    assert matches is None
    matches, _ = check_extension(None, "unknown", Path("blob"))
    assert matches is None


def test_empty_file_is_identified(tmp_path: Path) -> None:
    empty = tmp_path / "empty.bin"
    empty.write_bytes(b"")
    guess = sniff_builtin(empty)
    assert guess is not None
    assert guess.format_id == "empty"
    assert guess.family == "empty"
    detection = detect_file(empty)
    assert detection.family in {"empty", "binary", "unknown"}
