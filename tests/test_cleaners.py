"""Metadata stripping and editing tests."""

from __future__ import annotations

import gzip
import os
import zipfile
from pathlib import Path

import pytest
from pypdf import PdfReader

from conftest import gzip_header_name, make_jpeg, make_pdf, make_wav, make_zip, wav_tag_count
from rattlescan.cleaners import strip_file
from rattlescan.editor import SetOptions, set_metadata
from rattlescan.scanner import scan_path


def _section_map(report, name: str) -> dict[str, object]:
    section = report.get_section(name)
    assert section is not None, f"missing section {name}"
    return {item.label: item.value for item in section.items}


def test_strip_jpeg_losslessly_removes_metadata_and_keeps_orientation(tmp_path: Path) -> None:
    src = make_jpeg(tmp_path / "photo.jpg", orientation=6)
    dst = tmp_path / "clean.jpg"
    original = src.read_bytes()
    result = strip_file(src, dst)
    assert result.success, result.message
    assert result.format_id == "jpeg"
    assert "lossless" in result.method.lower()
    assert src.read_bytes() == original
    report = scan_path(dst)
    image = _section_map(report, "Image Metadata")
    assert image["Format"] == "JPEG"
    assert image["EXIF: Orientation"] == 6
    assert "EXIF: Make" not in image
    assert "EXIF: Artist" not in image
    assert "Comment" not in image


def test_strip_png_removes_text_chunks_and_keeps_orientation(tmp_path: Path) -> None:
    from PIL import Image, PngImagePlugin

    src = tmp_path / "image.png"
    image = Image.new("RGB", (16, 16), (10, 200, 40))
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", "Alice")
    info.add_text("Software", "TestTool")
    exif = Image.Exif()
    exif[274] = 3
    image.save(src, pnginfo=info, exif=exif)
    dst = tmp_path / "clean.png"
    result = strip_file(src, dst)
    assert result.success, result.message
    assert result.format_id == "png"
    report = scan_path(dst)
    metadata = _section_map(report, "Image Metadata")
    assert "PNG Text: Author" not in metadata
    assert "PNG Text: Software" not in metadata
    assert metadata["EXIF: Orientation"] == 3


def test_strip_pdf_clears_info_and_xmp_but_keeps_pages(tmp_path: Path) -> None:
    src = make_pdf(tmp_path / "doc.pdf")
    dst = tmp_path / "clean.pdf"
    result = strip_file(src, dst)
    assert result.success, result.message
    assert result.format_id == "pdf"
    reader = PdfReader(str(dst))
    assert len(reader.pages) == 1
    assert not reader.metadata
    report = scan_path(dst)
    pdf = _section_map(report, "PDF Metadata")
    assert "Info: Title" not in pdf
    assert "Info: Author" not in pdf


def test_strip_audio_removes_tags(tmp_path: Path) -> None:
    src = make_wav(tmp_path / "sound.wav")
    assert wav_tag_count(src) > 0
    dst = tmp_path / "clean.wav"
    result = strip_file(src, dst)
    assert result.success, result.message
    assert wav_tag_count(dst) == 0
    assert wav_tag_count(src) > 0


def test_strip_zip_clears_comment_and_normalises_timestamps(tmp_path: Path) -> None:
    src = make_zip(tmp_path / "archive.zip")
    dst = tmp_path / "clean.zip"
    result = strip_file(src, dst)
    assert result.success, result.message
    with zipfile.ZipFile(dst) as archive:
        assert archive.comment == b""
        assert archive.namelist() == ["hello.txt", "../../escape.txt"]
        for info in archive.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.extra == b""


def test_strip_gzip_removes_header_filename(tmp_path: Path) -> None:
    src = tmp_path / "file.gz"
    payload = b"hello gzip" * 100
    with (
        src.open("wb") as raw,
        gzip.GzipFile(filename="secret-name.txt", mode="wb", fileobj=raw, mtime=123456) as writer,
    ):
        writer.write(payload)
    assert gzip_header_name(src.read_bytes()) == "secret-name.txt"
    dst = tmp_path / "clean.gz"
    result = strip_file(src, dst)
    assert result.success, result.message
    assert gzip_header_name(dst.read_bytes()) is None
    assert gzip.decompress(dst.read_bytes()) == payload


def test_strip_ooxml_scrubs_properties_and_authors(sample_dir: Path, tmp_path: Path) -> None:
    src = sample_dir / "doc.docx"
    dst = tmp_path / "clean.docx"
    result = strip_file(src, dst)
    assert result.success, result.message
    report = scan_path(dst)
    office = _section_map(report, "Office Document Metadata")
    assert "Author" not in office
    assert "Title" not in office
    assert "Application" not in office
    with zipfile.ZipFile(dst) as archive:
        names = archive.namelist()
        assert "docProps/thumbnail.jpeg" not in names
        comments = archive.read("word/comments.xml").decode("utf-8")
        assert "Note" in comments
        assert "Carol" not in comments
        assert "2024-02-03" not in comments
        rels = archive.read("_rels/.rels").decode("utf-8")
        assert "thumbnail" not in rels


def test_strip_odf_and_epub(sample_dir: Path, tmp_path: Path) -> None:
    odt_dst = tmp_path / "clean.odt"
    odt_result = strip_file(sample_dir / "doc.odt", odt_dst)
    assert odt_result.success, odt_result.message
    odt = _section_map(scan_path(odt_dst), "Office Document Metadata")
    assert "Title" not in odt
    assert "Generator" not in odt
    assert "Thumbnail" not in odt
    with zipfile.ZipFile(odt_dst) as archive:
        assert "Thumbnails/thumbnail.png" not in archive.namelist()
        assert b"Thumbnails" not in archive.read("META-INF/manifest.xml")

    epub_dst = tmp_path / "clean.epub"
    epub_result = strip_file(sample_dir / "book.epub", epub_dst)
    assert epub_result.success, epub_result.message
    epub = _section_map(scan_path(epub_dst), "Office Document Metadata")
    assert epub["EPUB Title"] == "Book Title"
    assert "EPUB Author" not in epub
    with zipfile.ZipFile(epub_dst) as archive:
        assert "META-INF/metadata.xml" not in archive.namelist()
        assert b"Alice" not in archive.read("OEBPS/content.opf")


def test_strip_svg_removes_metadata(sample_dir: Path, tmp_path: Path) -> None:
    dst = tmp_path / "clean.svg"
    result = strip_file(sample_dir / "pic.svg", dst)
    assert result.success, result.message
    text = dst.read_text(encoding="utf-8")
    assert "<metadata" not in text
    assert "secret" not in text


def test_strip_webp_removes_metadata_when_supported(tmp_path: Path) -> None:
    from PIL import Image, features

    if not features.check("webp"):
        pytest.skip("Pillow built without WebP support")
    src = tmp_path / "image.webp"
    image = Image.new("RGB", (16, 16), (120, 20, 200))
    exif = Image.Exif()
    exif[271] = "WebCam"
    exif[274] = 6
    image.save(src, format="WEBP", exif=exif, quality=85)
    dst = tmp_path / "clean.webp"
    result = strip_file(src, dst)
    assert result.success, result.message
    assert result.format_id == "webp"
    with Image.open(dst) as cleaned:
        assert cleaned.size == (16, 16)
        assert not cleaned.getexif().get(271)
    report = scan_path(dst)
    metadata = _section_map(report, "Image Metadata")
    assert metadata["Format"] == "WEBP"


def test_strip_symlink_replaces_link_not_target(sample_dir: Path, tmp_path: Path) -> None:
    target = make_jpeg(tmp_path / "real.jpg")
    before = target.read_bytes()
    link = tmp_path / "link.jpg"
    link.symlink_to(target)
    result = strip_file(link, link)
    assert result.success, result.message
    assert not link.is_symlink()
    assert link.is_file()
    assert target.read_bytes() == before


def test_strip_unsupported_type_reports_failure(tmp_path: Path) -> None:
    src = tmp_path / "blob.bin"
    src.write_bytes(b"not a known container")
    result = strip_file(src, tmp_path / "blob.clean")
    assert not result.success
    assert result.message


def test_edit_filesystem_metadata(tmp_path: Path) -> None:
    target = tmp_path / "target.txt"
    target.write_text("hello\n", encoding="utf-8")
    options = SetOptions(
        mtime=1_600_000_000.0,
        atime=1_600_000_100.0,
        chmod=0o600,
    )
    changes = set_metadata(target, options)
    assert any("mtime" in change for change in changes)
    stat = target.stat()
    assert int(stat.st_mtime) == 1_600_000_000
    assert int(stat.st_atime) == 1_600_000_100
    assert stat.st_mode & 0o777 == 0o600

    xattr_supported = True
    try:
        os.setxattr(target, "user.rattlescan_test", b"value", follow_symlinks=False)
    except OSError:
        xattr_supported = False
    if xattr_supported:
        set_metadata(
            target,
            SetOptions(
                remove_xattrs=["user.rattlescan_test"],
                xattrs={"user.rattlescan_added": "abc"},
            ),
        )
        assert os.getxattr(target, "user.rattlescan_added") == b"abc"
        assert "user.rattlescan_test" not in os.listxattr(target)


def test_edit_image_exif_gps_and_remove(tmp_path: Path) -> None:
    target = make_jpeg(tmp_path / "photo.jpg", orientation=6)
    changes = set_metadata(
        target,
        SetOptions(
            exif={"Make": "EditedMake", "Artist": "Bob"},
            gps=(37.7749, -122.4194),
        ),
    )
    assert any("EXIF Make" in change for change in changes)
    image = _section_map(scan_path(target), "Image Metadata")
    assert image["EXIF: Make"] == "EditedMake"
    assert image["EXIF: Artist"] == "Bob"
    assert image["GPS Coordinates"] == "37.774900, -122.419400"
    assert image["EXIF: Orientation"] == 6

    set_metadata(target, SetOptions(remove_exif=["Artist"]))
    image = _section_map(scan_path(target), "Image Metadata")
    assert "EXIF: Artist" not in image
    assert image["EXIF: Make"] == "EditedMake"


def test_edit_pdf_audio_and_office_metadata(sample_dir: Path, tmp_path: Path) -> None:
    pdf = tmp_path / "edit.pdf"
    make_pdf(pdf)
    set_metadata(pdf, SetOptions(tags={"title": "Edited", "author": "Bob"}))
    reader = PdfReader(str(pdf))
    assert reader.metadata is not None
    assert reader.metadata.title == "Edited"
    assert reader.metadata.author == "Bob"
    set_metadata(pdf, SetOptions(remove_tags=["author"]))
    reader = PdfReader(str(pdf))
    assert reader.metadata is not None
    assert "/Author" not in reader.metadata

    wav = tmp_path / "edit.wav"
    make_wav(wav)
    set_metadata(wav, SetOptions(tags={"title": "Song"}, remove_tags=["artist"]))
    media = _section_map(scan_path(wav), "Audio/Video Metadata")
    assert media["Tag: TIT2"] == "Song"
    assert "Tag: TPE1" not in media

    docx = tmp_path / "edit.docx"
    docx.write_bytes((sample_dir / "doc.docx").read_bytes())
    set_metadata(docx, SetOptions(tags={"title": "New Title", "author": "Carol"}))
    office = _section_map(scan_path(docx), "Office Document Metadata")
    assert office["Title"] == "New Title"
    assert office["Author"] == "Carol"


def test_edit_refuses_symlink(tmp_path: Path) -> None:
    real = tmp_path / "real.txt"
    real.write_text("x", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(RuntimeError, match="symlink"):
        set_metadata(link, SetOptions(chmod=0o600))


def test_set_noop_pdf_office_and_untagged_audio_do_not_rewrite(
    sample_dir: Path, tmp_path: Path
) -> None:
    pdf = tmp_path / "doc.pdf"
    make_pdf(pdf)
    before = pdf.read_bytes()
    changes = set_metadata(pdf, SetOptions(remove_tags=["keywords"]))
    assert any("not present" in change for change in changes)
    assert pdf.read_bytes() == before

    docx = tmp_path / "doc.docx"
    docx.write_bytes((sample_dir / "doc.docx").read_bytes())
    before = docx.read_bytes()
    changes = set_metadata(docx, SetOptions(remove_tags=["language"]))
    assert any("not present" in change for change in changes)
    assert docx.read_bytes() == before

    import wave

    wav = tmp_path / "bare.wav"
    with wave.open(str(wav), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(8000)
        handle.writeframes(b"\x00\x00" * 100)
    before = wav.read_bytes()
    changes = set_metadata(wav, SetOptions(remove_tags=["artist"]))
    assert any("not present" in change for change in changes)
    assert wav.read_bytes() == before
    assert wav_tag_count(wav) == 0


def test_set_office_preserves_permissions(sample_dir: Path, tmp_path: Path) -> None:
    docx = tmp_path / "perms.docx"
    docx.write_bytes((sample_dir / "doc.docx").read_bytes())
    docx.chmod(0o640)
    set_metadata(docx, SetOptions(tags={"title": "Permission Test"}))
    assert docx.stat().st_mode & 0o777 == 0o640
    assert _section_map(scan_path(docx), "Office Document Metadata")["Title"] == "Permission Test"


def test_set_refuses_non_regular_files(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with pytest.raises(RuntimeError, match="non-regular"):
        set_metadata(fifo, SetOptions(chmod=0o600))
    with pytest.raises(RuntimeError, match="non-regular"):
        set_metadata(tmp_path, SetOptions(chmod=0o700))


def test_strip_tar_uses_actual_compression_not_suffix(tmp_path: Path) -> None:
    import tarfile

    payload = tmp_path / "payload.txt"
    payload.write_text("tar payload\n", encoding="utf-8")

    plain_mislabeled = tmp_path / "plain.tar.gz"
    with tarfile.open(plain_mislabeled, "w") as archive:
        archive.add(payload, arcname="payload.txt")
    plain_out = tmp_path / "plain.out"
    result = strip_file(plain_mislabeled, plain_out)
    assert result.success, result.message
    assert plain_out.read_bytes()[:2] != b"\x1f\x8b"
    assert tarfile.is_tarfile(plain_out)

    gzip_mislabeled = tmp_path / "gzipped.tar"
    with tarfile.open(gzip_mislabeled, "w:gz") as archive:
        archive.add(payload, arcname="payload.txt")
    gzip_out = tmp_path / "gzip.out"
    result = strip_file(gzip_mislabeled, gzip_out)
    assert result.success, result.message
    assert gzip_out.read_bytes()[:2] == b"\x1f\x8b"
    assert tarfile.is_tarfile(gzip_out)


def test_strip_animated_gif_preserves_timing_loop_and_disposal(tmp_path: Path) -> None:
    from PIL import Image

    src = tmp_path / "anim.gif"
    frames = [Image.new("RGB", (8, 8), color).convert("P") for color in ("red", "green", "blue")]
    frames[0].save(
        src,
        save_all=True,
        append_images=frames[1:],
        duration=[100, 200, 300],
        loop=2,
        disposal=[1, 2, 1],
    )
    dst = tmp_path / "clean.gif"
    result = strip_file(src, dst)
    assert result.success, result.message
    with Image.open(dst) as cleaned:
        assert cleaned.n_frames == 3
        assert cleaned.info.get("loop") == 2
        durations = []
        disposals = []
        for index in range(cleaned.n_frames):
            cleaned.seek(index)
            durations.append(cleaned.info.get("duration"))
            disposals.append(getattr(cleaned, "disposal_method", None))
        assert durations == [100, 200, 300]
        assert disposals == [1, 2, 1]


def test_set_embedded_preflight_does_not_mutate_filesystem(tmp_path: Path) -> None:
    blob = tmp_path / "unknown.bin"
    blob.write_bytes(b"not a supported embedded editor format")
    known = 1_600_000_000.0
    os.utime(blob, (known, known))
    with pytest.raises(RuntimeError, match="no embedded metadata editor"):
        set_metadata(
            blob,
            SetOptions(
                mtime=known + 500,
                tags={"title": "should not apply"},
            ),
        )
    assert int(blob.stat().st_mtime) == int(known)


def test_strip_ooxml_preserves_large_unchanged_part(sample_dir: Path, tmp_path: Path) -> None:
    src = tmp_path / "large.docx"
    with zipfile.ZipFile(sample_dir / "doc.docx") as base, zipfile.ZipFile(src, "w") as out:
        for info in base.infolist():
            out.writestr(info, base.read(info.filename))
        payload = b"media-payload-" * 200_000  # ~2.8 MiB unchanged entry
        out.writestr("word/media/video.bin", payload)
    dst = tmp_path / "clean.docx"
    result = strip_file(src, dst)
    assert result.success, result.message
    with zipfile.ZipFile(dst) as archive:
        assert archive.read("word/media/video.bin") == payload
        assert "docProps/thumbnail.jpeg" not in archive.namelist()
