"""Shared binary fixtures for rattlescan tests."""

from __future__ import annotations

import gzip
import sqlite3
import struct
import tarfile
import wave
import zipfile
from pathlib import Path

import pytest
from PIL import Image, PngImagePlugin
from pypdf import PdfWriter

DOCX_CORE = """<?xml version="1.0" encoding="UTF-8"?>
<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
 xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">
<dc:creator>Alice</dc:creator><dc:title>Secret Title</dc:title>
<cp:lastModifiedBy>Bob</cp:lastModifiedBy><cp:revision>7</cp:revision>
<dcterms:created>2024-01-02T03:04:05Z</dcterms:created></cp:coreProperties>"""

DOCX_APP = """<?xml version="1.0" encoding="UTF-8"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">
<Application>Microsoft Word</Application><Company>Acme</Company><TotalTime>42</TotalTime></Properties>"""

DOCX_CUSTOM = """<?xml version="1.0" encoding="UTF-8"?>
<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"
 xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">
<property fmtid="{D5CDD505-2E9C-101B-9397-08002B2CF9AE}" pid="2" name="SecretProp">
<vt:lpwstr>CustomValue</vt:lpwstr></property></Properties>"""

ODF_META = """<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
 xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"
 xmlns:dc="http://purl.org/dc/elements/1.1/">
<office:meta><meta:generator>LibreOffice</meta:generator>
<dc:creator>Alice</dc:creator><dc:title>ODF Title</dc:title></office:meta>
</office:document-meta>"""

ODF_MANIFEST = """<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
<manifest:file-entry manifest:full-path="/" manifest:media-type="application/vnd.oasis.opendocument.text"/>
<manifest:file-entry manifest:full-path="Thumbnails/thumbnail.png" manifest:media-type="image/png"/>
</manifest:manifest>"""

EPUB_OPF = """<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0">
<metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
<dc:title>Book Title</dc:title><dc:creator>Alice</dc:creator>
<dc:identifier id="uid">urn:uuid:1234</dc:identifier><dc:language>en</dc:language>
<meta property="dcterms:modified">2024-01-01T00:00:00Z</meta>
</metadata>
<manifest><item id="c1" href="c1.xhtml" media-type="application/xhtml+xml"/></manifest>
<spine><itemref idref="c1"/></spine></package>"""


def make_jpeg(path: Path, *, orientation: int = 6) -> Path:
    image = Image.new("RGB", (32, 24), (200, 30, 40))
    exif = Image.Exif()
    exif[271] = "TestMake"
    exif[272] = "TestModel"
    exif[274] = orientation
    exif[315] = "Alice"
    image.save(path, exif=exif, comment=b"secret comment", quality=90)
    return path


def make_png(path: Path) -> Path:
    image = Image.new("RGB", (16, 16), (10, 200, 40))
    info = PngImagePlugin.PngInfo()
    info.add_text("Author", "Alice")
    info.add_text("Software", "TestTool")
    exif = Image.Exif()
    exif[274] = 3
    image.save(path, exif=exif, pnginfo=info)
    return path


def make_pdf(path: Path, *, title: str = "Secret Doc", author: str = "Alice") -> Path:
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    writer.add_metadata({"/Title": title, "/Author": author, "/Producer": "TestProducer"})
    with path.open("wb") as handle:
        writer.write(handle)
    return path


def make_wav(path: Path) -> Path:
    with wave.open(str(path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(8000)
        handle.writeframes(b"\x00\x00" * 400)
    from mutagen.id3 import TIT2, TPE1
    from mutagen.wave import WAVE

    audio = WAVE(path)
    audio.add_tags()
    audio.tags.add(TIT2(encoding=3, text=["Hello"]))
    audio.tags.add(TPE1(encoding=3, text=["Alice"]))
    audio.save()
    return path


def make_docx(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" '
            'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
            "</Types>",
        )
        archive.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
            '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail" Target="docProps/thumbnail.jpeg"/>'
            "</Relationships>",
        )
        archive.writestr("docProps/core.xml", DOCX_CORE)
        archive.writestr("docProps/app.xml", DOCX_APP)
        archive.writestr("docProps/custom.xml", DOCX_CUSTOM)
        archive.writestr("docProps/thumbnail.jpeg", b"thumb")
        archive.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            "<w:body><w:p><w:r><w:t>Hello</w:t></w:r></w:p></w:body></w:document>",
        )
        archive.writestr(
            "word/_rels/document.xml.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
            'Target="http://example.invalid/leak" TargetMode="External"/></Relationships>',
        )
        archive.writestr(
            "word/comments.xml",
            '<?xml version="1.0"?><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            '<w:comment w:id="1" w:author="Carol" w:date="2024-02-03T04:05:06Z">'
            "<w:p><w:r><w:t>Note</w:t></w:r></w:p></w:comment></w:comments>",
        )
        archive.writestr("word/vbaProject.bin", b"macrobytes")
    return path


def make_odt(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        archive.writestr("meta.xml", ODF_META)
        archive.writestr(
            "content.xml",
            '<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"/>',
        )
        archive.writestr("Thumbnails/thumbnail.png", b"thumb")
        archive.writestr("META-INF/manifest.xml", ODF_MANIFEST)
    return path


def make_epub(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("mimetype", "application/epub+zip")
        archive.writestr(
            "META-INF/container.xml",
            '<?xml version="1.0"?><container xmlns="urn:oasis:names:tc:opendocument:xmlns:container">'
            '<rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>',
        )
        archive.writestr("OEBPS/content.opf", EPUB_OPF)
        archive.writestr(
            "OEBPS/c1.xhtml",
            '<html xmlns="http://www.w3.org/1999/xhtml"><body><p>Hi</p></body></html>',
        )
        archive.writestr("META-INF/metadata.xml", "<metadata>secret</metadata>")
    return path


def make_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        archive.comment = b"archive comment"
        archive.writestr("hello.txt", "hello world\n")
        archive.writestr("../../escape.txt", "traversal")
    return path


def make_sqlite(path: Path) -> Path:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT)")
    connection.execute("INSERT INTO users(name) VALUES ('alice')")
    connection.commit()
    connection.close()
    return path


@pytest.fixture
def sample_dir(tmp_path: Path) -> Path:
    root = tmp_path / "samples"
    root.mkdir()
    make_jpeg(root / "photo.jpg")
    make_png(root / "image.png")
    make_pdf(root / "doc.pdf")
    make_wav(root / "sound.wav")
    make_docx(root / "doc.docx")
    make_odt(root / "doc.odt")
    make_epub(root / "book.epub")
    make_zip(root / "archive.zip")
    make_sqlite(root / "data.db")
    (root / "config.json").write_text('{"name": "test", "items": [1, 2, 3]}\n', encoding="utf-8")
    (root / "page.html").write_text(
        "<!doctype html><html><head><title>Page</title>"
        '<meta name="author" content="Alice"><script src="x.js"></script></head>'
        '<body><a href="https://example.com">x</a><form></form></body></html>',
        encoding="utf-8",
    )
    (root / "notes.md").write_text(
        "---\ntitle: Hello\nauthor: Alice\n---\n# Heading\n", encoding="utf-8"
    )
    (root / "pic.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10">'
        "<metadata>secret</metadata><script>alert(1)</script></svg>",
        encoding="utf-8",
    )
    (root / "fake.jpg").write_bytes(b"%PDF-1.4\n%fake\n%%EOF\n")
    (root / "blob.bin").write_bytes(bytes(range(256)) * 4)
    (root / "plain.txt").write_bytes(b"hello text\n" * 20)
    (root / "plain.txt.gz").write_bytes(gzip.compress(b"hello text\n" * 100))
    with tarfile.open(root / "arc.tar", "w") as archive:
        archive.add(root / "plain.txt", arcname="plain.txt")
    composite = root / "composite.bin"
    composite.write_bytes(
        (root / "image.png").read_bytes()
        + (root / "photo.jpg").read_bytes()
        + (root / "doc.pdf").read_bytes()
    )
    sub = root / "sub"
    sub.mkdir()
    (sub / "inner.txt").write_text("inner\n", encoding="utf-8")
    return root


def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    import zlib

    return (
        len(data).to_bytes(4, "big")
        + chunk_type
        + data
        + (zlib.crc32(chunk_type + data) & 0xFFFFFFFF).to_bytes(4, "big")
    )


def gzip_header_name(data: bytes) -> str | None:
    flags = data[3]
    if not flags & 0x8:
        return None
    end = data.find(b"\x00", 10)
    return data[10:end].decode() if end != -1 else None


def wav_tag_count(path: Path) -> int:
    import mutagen

    audio = mutagen.File(path)
    return len(audio.tags) if audio is not None and audio.tags is not None else 0


# Keep imports referenced for linters/static tools.
_ = struct
