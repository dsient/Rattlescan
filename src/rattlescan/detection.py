"""Content-based file type detection with a pure-Python fallback.

Detection uses built-in magic-byte signatures first (always available) and
enriches the result with ``python-magic``/libmagic when the system library is
installed. Container formats (ZIP-based office documents, ODF, EPUB, APK, JAR)
are inspected so detection does not depend on the filename extension.
"""

from __future__ import annotations

import mimetypes
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rattlescan.models import Detection
from rattlescan.utils import is_probably_text, read_head

try:  # pragma: no cover - exercised implicitly when libmagic is present
    import magic as _magic_module
except Exception:  # pragma: no cover
    _magic_module = None


@dataclass(slots=True)
class BuiltinGuess:
    format_id: str
    mime: str
    description: str
    family: str
    extensions: tuple[str, ...] = ()


_SIMPLE_SIGNATURES: tuple[tuple[bytes, int, BuiltinGuess], ...] = (
    (b"%PDF-", 0, BuiltinGuess("pdf", "application/pdf", "PDF document", "pdf", (".pdf",))),
    (
        b"\x89PNG\r\n\x1a\n",
        0,
        BuiltinGuess("png", "image/png", "PNG image", "image", (".png",)),
    ),
    (
        b"\xff\xd8\xff",
        0,
        BuiltinGuess("jpeg", "image/jpeg", "JPEG image", "image", (".jpg", ".jpeg")),
    ),
    (b"GIF87a", 0, BuiltinGuess("gif", "image/gif", "GIF image", "image", (".gif",))),
    (b"GIF89a", 0, BuiltinGuess("gif", "image/gif", "GIF image", "image", (".gif",))),
    (b"BM", 0, BuiltinGuess("bmp", "image/bmp", "BMP image", "image", (".bmp",))),
    (
        b"II*\x00",
        0,
        BuiltinGuess(
            "tiff", "image/tiff", "TIFF image (little-endian)", "image", (".tif", ".tiff")
        ),
    ),
    (
        b"MM\x00*",
        0,
        BuiltinGuess("tiff", "image/tiff", "TIFF image (big-endian)", "image", (".tif", ".tiff")),
    ),
    (
        b"8BPS",
        0,
        BuiltinGuess("psd", "image/vnd.adobe.photoshop", "Photoshop document", "image", (".psd",)),
    ),
    (
        b"\x00\x00\x01\x00",
        0,
        BuiltinGuess("ico", "image/x-icon", "Windows icon", "image", (".ico",)),
    ),
    (
        b"\x00\x00\x02\x00",
        0,
        BuiltinGuess("cur", "image/x-icon", "Windows cursor", "image", (".cur",)),
    ),
    (
        b"\x7fELF",
        0,
        BuiltinGuess("elf", "application/x-elf", "ELF executable or object", "executable"),
    ),
    (
        b"\x00asm",
        0,
        BuiltinGuess("wasm", "application/wasm", "WebAssembly module", "executable", (".wasm",)),
    ),
    (
        b"MThd",
        0,
        BuiltinGuess("midi", "audio/midi", "Standard MIDI file", "audio", (".mid", ".midi")),
    ),
    (b"fLaC", 0, BuiltinGuess("flac", "audio/flac", "FLAC audio", "audio", (".flac",))),
    (
        b"OggS",
        0,
        BuiltinGuess("ogg", "audio/ogg", "Ogg container", "audio", (".ogg", ".oga", ".opus")),
    ),
    (b"ID3", 0, BuiltinGuess("mp3", "audio/mpeg", "MP3 audio with ID3 tag", "audio", (".mp3",))),
    (b"\xff\xfb", 0, BuiltinGuess("mp3", "audio/mpeg", "MPEG audio (MP3)", "audio", (".mp3",))),
    (b"\xff\xf3", 0, BuiltinGuess("mp3", "audio/mpeg", "MPEG audio (MP3)", "audio", (".mp3",))),
    (b"\xff\xf2", 0, BuiltinGuess("mp3", "audio/mpeg", "MPEG audio (MP3)", "audio", (".mp3",))),
    (
        b"SQLite format 3\x00",
        0,
        BuiltinGuess(
            "sqlite",
            "application/vnd.sqlite3",
            "SQLite 3 database",
            "database",
            (".sqlite", ".sqlite3", ".db"),
        ),
    ),
    (b"PK\x03\x04", 0, BuiltinGuess("zip", "application/zip", "ZIP archive", "archive", (".zip",))),
    (
        b"PK\x05\x06",
        0,
        BuiltinGuess("zip", "application/zip", "Empty ZIP archive", "archive", (".zip",)),
    ),
    (
        b"PK\x07\x08",
        0,
        BuiltinGuess("zip", "application/zip", "ZIP archive (spanned)", "archive", (".zip",)),
    ),
    (
        b"\x1f\x8b",
        0,
        BuiltinGuess(
            "gzip", "application/gzip", "gzip compressed data", "archive", (".gz", ".tgz")
        ),
    ),
    (
        b"BZh",
        0,
        BuiltinGuess(
            "bzip2", "application/x-bzip2", "bzip2 compressed data", "archive", (".bz2", ".tbz2")
        ),
    ),
    (
        b"\xfd7zXZ\x00",
        0,
        BuiltinGuess("xz", "application/x-xz", "XZ compressed data", "archive", (".xz", ".txz")),
    ),
    (
        b"\x28\xb5\x2f\xfd",
        0,
        BuiltinGuess(
            "zstd", "application/zstd", "Zstandard compressed data", "archive", (".zst", ".zstd")
        ),
    ),
    (
        b"7z\xbc\xaf\x27\x1c",
        0,
        BuiltinGuess("7z", "application/x-7z-compressed", "7-Zip archive", "archive", (".7z",)),
    ),
    (
        b"Rar!\x1a\x07",
        0,
        BuiltinGuess("rar", "application/vnd.rar", "RAR archive", "archive", (".rar",)),
    ),
    (
        b"\x1aE\xdf\xa3",
        0,
        BuiltinGuess(
            "matroska", "video/x-matroska", "Matroska/WebM container", "video", (".mkv", ".webm")
        ),
    ),
    (b"FLV", 0, BuiltinGuess("flv", "video/x-flv", "Flash Video", "video", (".flv",))),
    (
        b"FORM",
        0,
        BuiltinGuess("aiff", "audio/aiff", "AIFF/IFF container", "audio", (".aiff", ".aif")),
    ),
    (
        b"\x1f\x9d",
        0,
        BuiltinGuess("compress", "application/x-compress", "compress'd data", "archive", (".Z",)),
    ),
)


def _sniff_zip_container(path: Path) -> BuiltinGuess | None:
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            if "[Content_Types].xml" in names:
                if any(name.startswith("word/") for name in names):
                    if any(name.endswith("vbaProject.bin") for name in names):
                        return BuiltinGuess(
                            "docm",
                            "application/vnd.ms-word.document.macroEnabled.12",
                            "Microsoft Word macro-enabled document",
                            "document",
                            (".docm",),
                        )
                    return BuiltinGuess(
                        "docx",
                        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        "Microsoft Word document (OOXML)",
                        "document",
                        (".docx", ".dotx"),
                    )
                if any(name.startswith("xl/") for name in names):
                    if any(name.endswith("vbaProject.bin") for name in names):
                        return BuiltinGuess(
                            "xlsm",
                            "application/vnd.ms-excel.sheet.macroEnabled.12",
                            "Microsoft Excel macro-enabled workbook",
                            "document",
                            (".xlsm",),
                        )
                    return BuiltinGuess(
                        "xlsx",
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        "Microsoft Excel workbook (OOXML)",
                        "document",
                        (".xlsx", ".xltx"),
                    )
                if any(name.startswith("ppt/") for name in names):
                    if any(name.endswith("vbaProject.bin") for name in names):
                        return BuiltinGuess(
                            "pptm",
                            "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
                            "Microsoft PowerPoint macro-enabled presentation",
                            "document",
                            (".pptm",),
                        )
                    return BuiltinGuess(
                        "pptx",
                        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                        "Microsoft PowerPoint presentation (OOXML)",
                        "document",
                        (".pptx", ".potx"),
                    )
            if "mimetype" in names:
                try:
                    raw = archive.read("mimetype").decode("ascii", errors="ignore").strip()
                except Exception:
                    raw = ""
                if raw == "application/epub+zip":
                    return BuiltinGuess(
                        "epub", "application/epub+zip", "EPUB e-book", "document", (".epub",)
                    )
                if raw.startswith("application/vnd.oasis.opendocument."):
                    suffix = raw.rsplit(".", 1)[-1]
                    ext = f".{suffix}"
                    return BuiltinGuess(
                        f"odf-{suffix}",
                        raw,
                        f"OpenDocument ({suffix})",
                        "document",
                        (ext,),
                    )
            if "AndroidManifest.xml" in names:
                return BuiltinGuess(
                    "apk",
                    "application/vnd.android.package-archive",
                    "Android package",
                    "archive",
                    (".apk",),
                )
            if "META-INF/MANIFEST.MF" in names:
                return BuiltinGuess(
                    "jar",
                    "application/java-archive",
                    "Java archive",
                    "archive",
                    (".jar", ".war", ".ear"),
                )
    except OSError, zipfile.BadZipFile, KeyError:
        return None
    return None


def sniff_builtin(path: Path, head: bytes | None = None) -> BuiltinGuess | None:
    """Identify common file formats from magic bytes without external tools."""
    if head is None:
        head = read_head(path, 512)
    if not head:
        return BuiltinGuess("empty", "application/x-empty", "Empty file", "empty")

    for magic_bytes, offset, guess in _SIMPLE_SIGNATURES:
        if head[offset : offset + len(magic_bytes)] == magic_bytes:
            if guess.format_id == "zip":
                container = _sniff_zip_container(path)
                if container:
                    return container
            if guess.format_id == "aiff" and head[8:12] != b"AIFF":
                # FORM container could also be IFF/other; still note container.
                continue
            return guess

    # RIFF container family.
    if head[:4] == b"RIFF" and len(head) >= 12:
        kind = head[8:12]
        if kind == b"WEBP":
            return BuiltinGuess("webp", "image/webp", "WebP image", "image", (".webp",))
        if kind == b"WAVE":
            return BuiltinGuess("wav", "audio/wav", "WAVE audio", "audio", (".wav",))
        if kind == b"AVI ":
            return BuiltinGuess("avi", "video/x-msvideo", "AVI video", "video", (".avi",))
        return BuiltinGuess(
            "riff",
            "application/octet-stream",
            f"RIFF container ({kind.decode(errors='replace')})",
            "binary",
        )

    # ISO-BMFF (MP4, MOV, M4A, HEIC, AVIF).
    if len(head) >= 12 and head[4:8] == b"ftyp":
        brand = head[8:12]
        if brand in (b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"):
            return BuiltinGuess(
                "heic", "image/heic", "HEIC/HEIF image", "image", (".heic", ".heif")
            )
        if brand in (b"avif", b"avis"):
            return BuiltinGuess("avif", "image/avif", "AVIF image", "image", (".avif",))
        if brand in (b"M4A ", b"M4B ", b"M4P "):
            return BuiltinGuess("m4a", "audio/mp4", "MPEG-4 audio", "audio", (".m4a", ".m4b"))
        if brand == b"qt  ":
            return BuiltinGuess("mov", "video/quicktime", "QuickTime movie", "video", (".mov",))
        return BuiltinGuess("mp4", "video/mp4", "MPEG-4 media", "video", (".mp4", ".m4v"))

    # TAR has no leading magic; "ustar" lives at offset 257.
    if head[257:262] == b"ustar":
        return BuiltinGuess("tar", "application/x-tar", "POSIX tar archive", "archive", (".tar",))

    # Mach-O and Java class files share 0xCAFEBABE.
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    ):
        return BuiltinGuess("macho", "application/x-mach-binary", "Mach-O binary", "executable")
    if head[:4] == b"\xca\xfe\xba\xbe":
        major = int.from_bytes(head[6:8], "big")
        if 45 <= major <= 100:
            return BuiltinGuess(
                "class", "application/x-java-applet", "Java class file", "executable", (".class",)
            )
        return BuiltinGuess(
            "macho-fat", "application/x-mach-binary", "Mach-O universal binary", "executable"
        )
    if head[:2] == b"MZ" and len(head) >= 64:
        offset = int.from_bytes(head[60:64], "little")
        if 0 < offset < 4096 and head[offset : offset + 4] == b"PE\x00\x00":
            return BuiltinGuess(
                "pe",
                "application/vnd.microsoft.portable-executable",
                "Windows PE executable",
                "executable",
                (".exe", ".dll"),
            )
        return BuiltinGuess(
            "mz", "application/x-dosexec", "DOS MZ executable", "executable", (".exe", ".com")
        )

    return None


def _libmagic_detect(path: Path) -> tuple[str | None, str | None, str | None]:
    if _magic_module is None:
        return None, None, None
    mime = description = encoding = None
    try:
        mime = _magic_module.from_file(str(path), mime=True)
    except Exception:
        mime = None
    try:
        description = _magic_module.from_file(str(path))
    except Exception:
        description = None
    try:
        encoding = _magic_module.Magic(mime_encoding=True).from_file(str(path))
    except Exception:
        encoding = None
    if encoding in {"unknown-8bit", "binary"}:
        encoding = None
    return mime, description, encoding


def family_from_mime(mime: str | None) -> str:
    if not mime:
        return "unknown"
    mime = mime.split(";", 1)[0].strip().lower()
    if mime in {"application/x-empty", "inode/x-empty"}:
        return "empty"
    if mime.startswith("image/"):
        return "image"
    if mime == "application/pdf":
        return "pdf"
    if mime.startswith("audio/"):
        return "audio"
    if mime.startswith("video/"):
        return "video"
    if mime.startswith("font/") or mime in {
        "application/font-sfnt",
        "application/x-font-ttf",
        "application/x-font-otf",
        "application/vnd.ms-opentype",
        "application/x-font-woff",
    }:
        return "font"
    if mime.startswith("text/"):
        return "text"
    if mime in {
        "application/json",
        "application/ld+json",
        "application/xml",
        "application/xhtml+xml",
        "application/javascript",
        "application/ecmascript",
        "application/x-sh",
        "application/x-shellscript",
        "application/x-python",
        "application/x-python-code",
        "application/toml",
        "application/x-yaml",
        "application/yaml",
        "application/sql",
        "application/csv",
        "application/rtf",
    }:
        return "text"
    if mime in {
        "application/vnd.sqlite3",
        "application/x-sqlite3",
    }:
        return "database"
    if mime in {
        "application/x-elf",
        "application/x-executable",
        "application/x-pie-executable",
        "application/x-sharedlib",
        "application/x-object",
        "application/x-dosexec",
        "application/x-msdownload",
        "application/vnd.microsoft.portable-executable",
        "application/x-mach-binary",
        "application/wasm",
        "application/java-archive",
        "application/x-java-applet",
    }:
        return "executable" if mime != "application/java-archive" else "archive"
    if mime in {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.ms-word.document.macroEnabled.12",
        "application/vnd.ms-excel.sheet.macroEnabled.12",
        "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
        "application/epub+zip",
        "application/rtf",
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
        "application/vnd.oasis.opendocument.text",
        "application/vnd.oasis.opendocument.spreadsheet",
        "application/vnd.oasis.opendocument.presentation",
    }:
        return "document"
    if mime.startswith("application/vnd.oasis.opendocument."):
        return "document"
    if mime in {
        "application/zip",
        "application/x-tar",
        "application/gzip",
        "application/x-gzip",
        "application/x-bzip2",
        "application/x-xz",
        "application/zstd",
        "application/x-zstd",
        "application/x-7z-compressed",
        "application/vnd.rar",
        "application/x-rar",
        "application/x-rar-compressed",
        "application/x-compress",
        "application/vnd.android.package-archive",
        "application/java-archive",
    }:
        return "archive"
    if mime in {"application/octet-stream", "application/x-ole-storage"}:
        return "binary"
    return "unknown"


EXPECTED_EXTENSIONS: dict[str, set[str]] = {
    "image/jpeg": {".jpg", ".jpeg", ".jpe", ".jfif"},
    "image/png": {".png"},
    "image/gif": {".gif"},
    "image/bmp": {".bmp", ".dib"},
    "image/tiff": {".tif", ".tiff"},
    "image/webp": {".webp"},
    "image/heic": {".heic", ".heif"},
    "image/avif": {".avif"},
    "image/x-icon": {".ico", ".cur"},
    "image/vnd.adobe.photoshop": {".psd"},
    "application/pdf": {".pdf"},
    "application/x-empty": {""},
    "application/vnd.sqlite3": {".sqlite", ".sqlite3", ".db", ".db3"},
    "application/x-sqlite3": {".sqlite", ".sqlite3", ".db", ".db3"},
    "application/zip": {
        ".zip",
        ".jar",
        ".war",
        ".ear",
        ".apk",
        ".whl",
        ".egg",
        ".xpi",
        ".docx",
        ".xlsx",
        ".pptx",
        ".odt",
        ".ods",
        ".odp",
        ".epub",
    },
    "application/java-archive": {".jar", ".war", ".ear"},
    "application/vnd.android.package-archive": {".apk"},
    "application/gzip": {".gz", ".tgz", ".z"},
    "application/x-gzip": {".gz", ".tgz"},
    "application/x-tar": {".tar"},
    "application/x-bzip2": {".bz2", ".tbz2"},
    "application/x-xz": {".xz", ".txz"},
    "application/zstd": {".zst", ".zstd"},
    "application/x-7z-compressed": {".7z"},
    "application/vnd.rar": {".rar"},
    "application/x-rar": {".rar"},
    "application/x-rar-compressed": {".rar"},
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {".docx", ".dotx"},
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {".xlsx", ".xltx"},
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": {".pptx", ".potx"},
    "application/vnd.ms-word.document.macroEnabled.12": {".docm", ".dotm"},
    "application/vnd.ms-excel.sheet.macroEnabled.12": {".xlsm", ".xltm"},
    "application/vnd.ms-powerpoint.presentation.macroEnabled.12": {".pptm", ".potm"},
    "application/epub+zip": {".epub"},
    "application/vnd.oasis.opendocument.text": {".odt", ".ott"},
    "application/vnd.oasis.opendocument.spreadsheet": {".ods", ".ots"},
    "application/vnd.oasis.opendocument.presentation": {".odp", ".otp"},
    "application/msword": {".doc", ".dot"},
    "application/vnd.ms-excel": {".xls", ".xlt"},
    "application/vnd.ms-powerpoint": {".ppt", ".pot"},
    "audio/mpeg": {".mp3", ".mp2", ".mpga"},
    "audio/flac": {".flac"},
    "audio/ogg": {".ogg", ".oga", ".opus"},
    "audio/wav": {".wav", ".wave"},
    "audio/x-wav": {".wav"},
    "audio/mp4": {".m4a", ".m4b", ".m4p"},
    "audio/aiff": {".aiff", ".aif", ".aifc"},
    "audio/midi": {".mid", ".midi"},
    "video/mp4": {".mp4", ".m4v"},
    "video/quicktime": {".mov", ".qt"},
    "video/x-matroska": {".mkv", ".mk3d", ".mka"},
    "video/webm": {".webm"},
    "video/x-msvideo": {".avi"},
    "video/x-flv": {".flv"},
    "video/x-ms-wmv": {".wmv"},
    "video/mpeg": {".mpeg", ".mpg", ".mpe"},
}

_NO_EXTENSION_OK = {"executable", "binary", "unknown"}


def check_extension(
    mime: str | None, family: str, path: Path
) -> tuple[bool | None, tuple[str, ...]]:
    """Return ``(matches, expected_extensions)`` for the file's extension."""
    if not mime:
        return None, ()
    mime = mime.split(";", 1)[0].strip().lower()
    expected = EXPECTED_EXTENSIONS.get(mime)
    if expected is None:
        guess = mimetypes.guess_all_extensions(mime, strict=False)
        if guess:
            expected = {ext.lower() for ext in guess}
    if not expected:
        return None, ()
    ext = path.suffix.lower()
    if not ext and family in _NO_EXTENSION_OK:
        return True, tuple(sorted(expected))
    if ext == "" and mime.startswith("text/"):
        return None, tuple(sorted(expected))
    if ext in expected:
        return True, tuple(sorted(expected))
    # Versioned shared libraries such as libfoo.so.1 are valid enough.
    name = path.name.lower()
    if family == "executable" and ".so." in name and any(e.startswith(".so") for e in expected):
        return True, tuple(sorted(expected))
    return False, tuple(sorted(expected))


def detect_file(path: Path, head: bytes | None = None) -> Detection:
    """Detect a file's type from content, falling back gracefully without libmagic."""
    if head is None:
        head = read_head(path, 4096)
    builtin = sniff_builtin(path, head)
    magic_mime, magic_desc, magic_encoding = _libmagic_detect(path)

    mime = magic_mime
    description = magic_desc
    source_parts: list[str] = []
    if magic_mime or magic_desc:
        source_parts.append("libmagic")
    if builtin:
        source_parts.append("builtin")

    # Prefer specific container signatures over generic libmagic answers.
    if builtin and (
        mime is None
        or mime == "application/octet-stream"
        or (
            mime in {"application/zip", "application/x-zip-compressed"}
            and builtin.mime not in {"application/zip"}
        )
    ):
        mime = builtin.mime
        if not description or mime != magic_mime:
            description = builtin.description

    family = family_from_mime(mime)
    if family in {"unknown", "binary"} and builtin and builtin.family not in {"binary", "unknown"}:
        family = builtin.family
        if not mime:
            mime = builtin.mime
        if not description:
            description = builtin.description

    encoding = magic_encoding
    if family == "unknown":
        # Empty files and headerless text fall back to content heuristics.
        if not head:
            family = "empty"
            mime = mime or "application/x-empty"
            description = description or "Empty file"
        elif is_probably_text(head):
            family = "text"
            mime = mime or "text/plain"
            if not description:
                description = "Text file (heuristic; no magic signature)"
            if encoding is None:
                encoding = (
                    "utf-8?" if head.startswith(b"\xef\xbb\xbf") else "ascii/utf-8 (probable)"
                )
        else:
            family = "binary"
            mime = mime or "application/octet-stream"
            description = description or "Binary data (unknown format)"

    if family == "empty" and not description:
        description = "Empty file"

    matches, expected = check_extension(mime, family, path)
    return Detection(
        mime=mime,
        description=description,
        encoding=encoding,
        family=family,
        format_id=builtin.format_id if builtin else None,
        source="+".join(source_parts) or "heuristic",
        extension_matches=matches,
        expected_extensions=expected,
    )


def open_zip_info(path: Path) -> Any:  # pragma: no cover - convenience for external callers
    return zipfile.ZipFile(path)
