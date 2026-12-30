"""Edit embedded and filesystem metadata."""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

from rattlescan.detection import detect_file

try:
    from PIL import ExifTags, Image
    from PIL.TiffImagePlugin import IFDRational

    PIL_AVAILABLE = True
except ImportError:  # pragma: no cover
    Image = ExifTags = IFDRational = None  # type: ignore[assignment]
    PIL_AVAILABLE = False

try:
    import mutagen

    MUTAGEN_AVAILABLE = True
except ImportError:  # pragma: no cover
    mutagen = None  # type: ignore[assignment]
    MUTAGEN_AVAILABLE = False

try:
    from pypdf import PdfReader, PdfWriter

    PYPDF_AVAILABLE = True
except ImportError:  # pragma: no cover
    PdfReader = PdfWriter = None  # type: ignore[assignment]
    PYPDF_AVAILABLE = False


@dataclass(slots=True)
class SetOptions:
    mtime: float | None = None
    atime: float | None = None
    chmod: int | None = None
    xattrs: dict[str, str] = field(default_factory=dict)
    remove_xattrs: list[str] = field(default_factory=list)
    tags: dict[str, str] = field(default_factory=dict)
    remove_tags: list[str] = field(default_factory=list)
    exif: dict[str, str] = field(default_factory=dict)
    remove_exif: list[str] = field(default_factory=list)
    gps: tuple[float, float] | None = None

    @property
    def has_filesystem_changes(self) -> bool:
        return any(
            (
                self.mtime is not None,
                self.atime is not None,
                self.chmod is not None,
                bool(self.xattrs),
                bool(self.remove_xattrs),
            )
        )

    @property
    def has_embedded_changes(self) -> bool:
        return any((self.tags, self.remove_tags, self.exif, self.remove_exif, self.gps is not None))


def _atomic_rewrite(target: Path, transform) -> None:
    """Run ``transform(temp_path)`` on a temp copy then atomically replace target."""
    mode = stat.S_IMODE(target.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copyfile(target, tmp_path)
        transform(tmp_path)
        os.chmod(tmp_path, mode)
        with tmp_path.open("r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _set_filesystem(path: Path, options: SetOptions) -> list[str]:
    changes: list[str] = []
    if options.atime is not None or options.mtime is not None:
        st = path.lstat()
        atime = options.atime if options.atime is not None else st.st_atime
        mtime = options.mtime if options.mtime is not None else st.st_mtime
        os.utime(path, (atime, mtime), follow_symlinks=False)
        if options.mtime is not None:
            changes.append(
                f"mtime → {datetime.fromtimestamp(options.mtime, UTC).isoformat(timespec='seconds')}"
            )
        if options.atime is not None:
            changes.append(
                f"atime → {datetime.fromtimestamp(options.atime, UTC).isoformat(timespec='seconds')}"
            )
    if options.chmod is not None:
        os.chmod(path, options.chmod)
        changes.append(f"permissions → {options.chmod:04o}")
    for key, value in options.xattrs.items():
        os.setxattr(path, key, value.encode("utf-8"), follow_symlinks=False)
        changes.append(f"xattr {key} set ({len(value)} chars)")
    for key in options.remove_xattrs:
        try:
            os.removexattr(path, key, follow_symlinks=False)
            changes.append(f"xattr {key} removed")
        except OSError as exc:
            changes.append(f"xattr {key} not removed ({exc})")
    return changes


AUDIO_FIELD_ALIASES = {
    "title": "title",
    "artist": "artist",
    "album": "album",
    "albumartist": "albumartist",
    "album_artist": "albumartist",
    "date": "date",
    "year": "date",
    "genre": "genre",
    "comment": "comment",
    "track": "tracknumber",
    "tracknumber": "tracknumber",
    "disc": "discnumber",
    "discnumber": "discnumber",
    "composer": "composer",
    "copyright": "copyright",
}

MP4_KEYS = {
    "title": "\xa9nam",
    "artist": "\xa9ART",
    "album": "\xa9alb",
    "albumartist": "aART",
    "date": "\xa9day",
    "genre": "\xa9gen",
    "comment": "\xa9cmt",
    "composer": "\xa9wrt",
    "copyright": "cprt",
    "tracknumber": "trkn",
    "discnumber": "disk",
}

ID3_KEYS = {
    "title": "TIT2",
    "artist": "TPE1",
    "album": "TALB",
    "albumartist": "TPE2",
    "date": "TDRC",
    "genre": "TCON",
    "composer": "TCOM",
    "copyright": "TCOP",
    "tracknumber": "TRCK",
    "discnumber": "TPOS",
}

PDF_KEYS = {
    "title": "/Title",
    "author": "/Author",
    "subject": "/Subject",
    "keywords": "/Keywords",
    "creator": "/Creator",
    "producer": "/Producer",
    "creationdate": "/CreationDate",
    "moddate": "/ModDate",
    "trapped": "/Trapped",
}

OOXML_CORE = {
    "title": ("http://purl.org/dc/elements/1.1/", "title"),
    "author": ("http://purl.org/dc/elements/1.1/", "creator"),
    "creator": ("http://purl.org/dc/elements/1.1/", "creator"),
    "subject": ("http://purl.org/dc/elements/1.1/", "subject"),
    "keywords": ("http://purl.org/dc/elements/1.1/", "keywords"),
    "comment": ("http://purl.org/dc/elements/1.1/", "description"),
    "description": ("http://purl.org/dc/elements/1.1/", "description"),
    "category": (
        "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
        "category",
    ),
    "lastmodifiedby": (
        "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
        "lastModifiedBy",
    ),
    "revision": (
        "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
        "revision",
    ),
    "language": ("http://purl.org/dc/elements/1.1/", "language"),
}


def _find_audio_key(tags_obj: Any, key: str) -> Any | None:
    try:
        if key in tags_obj:
            return key
    except TypeError:
        pass
    keys = getattr(tags_obj, "keys", None)
    if callable(keys):
        for existing in list(keys()):
            if str(existing).lower() == key.lower():
                return existing
    return None


def _set_audio(path: Path, tags: dict[str, str], remove: list[str]) -> list[str]:
    if not MUTAGEN_AVAILABLE:
        raise RuntimeError("mutagen is not installed")
    easy = None
    try:
        easy = mutagen.File(str(path), easy=True)
    except Exception:
        easy = None
    if easy is not None:
        # Try the easy interface first. Keep changes local so a failed attempt
        # does not leak partial change messages into the fallback result.
        easy_changes: list[str] = []
        try:
            tags_obj = easy.tags
            dirty = False
            if tags:
                if tags_obj is None:
                    easy.add_tags()
                    tags_obj = easy.tags
                    if tags_obj is None:
                        raise RuntimeError("could not create tag container")
                for raw_key, value in tags.items():
                    key = AUDIO_FIELD_ALIASES.get(raw_key.lower(), raw_key)
                    target_key = _find_audio_key(tags_obj, key) or key
                    tags_obj[target_key] = [value]
                    easy_changes.append(f"audio tag {target_key} = {value!r}")
                    dirty = True
            if tags_obj is not None:
                for raw_key in remove:
                    key = AUDIO_FIELD_ALIASES.get(raw_key.lower(), raw_key)
                    existing = _find_audio_key(tags_obj, key)
                    if existing is not None:
                        del tags_obj[existing]
                        easy_changes.append(f"audio tag {existing} removed")
                        dirty = True
                    else:
                        easy_changes.append(f"audio tag {key} not present")
            else:
                for raw_key in remove:
                    key = AUDIO_FIELD_ALIASES.get(raw_key.lower(), raw_key)
                    easy_changes.append(f"audio tag {key} not present")
            if dirty:
                easy.save()
            return easy_changes
        except Exception:
            pass
    # Fallback for containers where easy tagging is limited (e.g. WAVE/ID3, MP4).
    audio = mutagen.File(str(path))
    if audio is None:
        raise RuntimeError("mutagen cannot edit this media container")
    tags_obj = audio.tags
    if tags_obj is None and tags:
        audio.add_tags()
        tags_obj = audio.tags
    class_name = type(tags_obj).__name__.lower() if tags_obj is not None else ""
    changes: list[str] = []
    dirty = False
    if tags:
        if tags_obj is None:
            raise RuntimeError("could not create tag container")
        for raw_key, value in tags.items():
            key = AUDIO_FIELD_ALIASES.get(raw_key.lower(), raw_key)
            existing_mp4 = _find_audio_key(tags_obj, MP4_KEYS.get(key, key))
            if "mp4" in class_name or existing_mp4 is not None:
                mp4_key = MP4_KEYS.get(key, key)
                if mp4_key in {"trkn", "disk"}:
                    try:
                        number = int(value.split("/")[0])
                        tags_obj[mp4_key] = [(number, 0)]
                    except ValueError as exc:
                        raise RuntimeError(f"{key} must be a track number: {value!r}") from exc
                else:
                    tags_obj[mp4_key] = [value]
                changes.append(f"MP4 tag {mp4_key} = {value!r}")
            elif "id3" in class_name or audio.__class__.__name__.lower() in {"wave", "mp3"}:
                frame_id = ID3_KEYS.get(key)
                if not frame_id:
                    raise RuntimeError(f"unsupported ID3 tag field: {raw_key}")
                import mutagen.id3 as id3

                frame_cls = id3.Frames.get(frame_id)
                if frame_cls is None:
                    raise RuntimeError(f"unsupported ID3 frame: {frame_id}")
                tags_obj.add(frame_cls(encoding=3, text=[value]))
                changes.append(f"ID3 {frame_id} = {value!r}")
            else:
                tags_obj[key] = [value]
                changes.append(f"tag {key} = {value!r}")
            dirty = True
    if tags_obj is not None:
        for raw_key in remove:
            key = AUDIO_FIELD_ALIASES.get(raw_key.lower(), raw_key)
            removed = False
            for candidate in dict.fromkeys((key, MP4_KEYS.get(key, key), ID3_KEYS.get(key, key))):
                if not candidate:
                    continue
                existing = _find_audio_key(tags_obj, candidate)
                if existing is not None:
                    del tags_obj[existing]
                    changes.append(f"audio tag {existing} removed")
                    removed = True
                    dirty = True
            if not removed:
                changes.append(f"audio tag {key} not present")
    else:
        for raw_key in remove:
            key = AUDIO_FIELD_ALIASES.get(raw_key.lower(), raw_key)
            changes.append(f"audio tag {key} not present")
    if dirty:
        audio.save()
    return changes


def _set_pdf(path: Path, tags: dict[str, str], remove: list[str]) -> list[str]:
    if not PYPDF_AVAILABLE:
        raise RuntimeError("pypdf is not installed")
    changes: list[str] = []
    reader = PdfReader(str(path))
    if reader.is_encrypted and not reader.decrypt(""):
        raise RuntimeError("PDF is password protected; cannot edit metadata")
    writer = PdfWriter(clone_from=reader)
    # ``writer.metadata`` returns a copy in pypdf; mutate a dict and assign it
    # back so removals and additions both persist.
    current: dict[str, Any] = dict(writer.metadata or {})
    dirty = False
    for raw_key, value in tags.items():
        key = PDF_KEYS.get(raw_key.lower())
        if key is None:
            raise RuntimeError(
                f"unsupported PDF metadata field: {raw_key} (use {', '.join(sorted(PDF_KEYS))})"
            )
        current[key] = value
        dirty = True
        changes.append(f"PDF {key[1:]} = {value!r}")
    for raw_key in remove:
        key = PDF_KEYS.get(raw_key.lower())
        if key is None:
            raise RuntimeError(f"unsupported PDF metadata field: {raw_key}")
        if key in current:
            del current[key]
            dirty = True
            changes.append(f"PDF {key[1:]} removed")
        else:
            changes.append(f"PDF {key[1:]} not present")
    if not dirty:
        return changes
    writer.metadata = current

    def _write(tmp: Path) -> None:
        with tmp.open("wb") as handle:
            writer.write(handle)

    _atomic_rewrite(path, _write)
    return changes


def _set_office_ooxml(path: Path, tags: dict[str, str], remove: list[str]) -> list[str]:
    changes: list[str] = []
    with zipfile.ZipFile(path) as archive:
        try:
            core_data = archive.read("docProps/core.xml")
        except KeyError as exc:
            raise RuntimeError("document has no docProps/core.xml core properties part") from exc
        namespaces: list[tuple[str, str]] = []
        try:
            for _, (prefix, uri) in ET.iterparse(io.BytesIO(core_data), events=("start-ns",)):
                namespaces.append((prefix, uri))
        except ET.ParseError:
            pass
        for prefix, uri in namespaces:
            with contextlib.suppress(ValueError):
                ET.register_namespace(prefix, uri)
        root = ET.fromstring(core_data)
        for prefix, uri in (
            ("dc", "http://purl.org/dc/elements/1.1/"),
            ("cp", "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"),
        ):
            with contextlib.suppress(ValueError):
                ET.register_namespace(prefix, uri)

        def _find(local: str) -> ET.Element | None:
            return next((child for child in root if child.tag.rsplit("}", 1)[-1] == local), None)

        dirty = False
        for raw_key, value in tags.items():
            spec = OOXML_CORE.get(raw_key.lower())
            if spec is None:
                raise RuntimeError(
                    f"unsupported document metadata field: {raw_key} (use {', '.join(sorted(OOXML_CORE))})"
                )
            namespace, local = spec
            element = _find(local)
            if element is None:
                element = ET.SubElement(root, f"{{{namespace}}}{local}")
            if element.text != value:
                dirty = True
            element.text = value
            changes.append(f"document {local} = {value!r}")
        for raw_key in remove:
            spec = OOXML_CORE.get(raw_key.lower())
            if spec is None:
                raise RuntimeError(f"unsupported document metadata field: {raw_key}")
            element = _find(spec[1])
            if element is not None:
                root.remove(element)
                dirty = True
                changes.append(f"document {spec[1]} removed")
            else:
                changes.append(f"document {spec[1]} not present")
        if not dirty:
            return changes
        new_core = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        entries = [(info, None) for info in archive.infolist()]

    mode = stat.S_IMODE(path.stat().st_mode)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(path) as source, zipfile.ZipFile(tmp_path, "w") as target:
            for info, _ in entries:
                new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new_info.compress_type = (
                    info.compress_type
                    if info.compress_type in {0, 8, 12, 14}
                    else zipfile.ZIP_DEFLATED
                )
                new_info.external_attr = info.external_attr
                data = (
                    new_core if info.filename == "docProps/core.xml" else source.read(info.filename)
                )
                target.writestr(new_info, data)
        os.chmod(tmp_path, mode)
        with tmp_path.open("r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return changes


def _exif_tag_id(name: str) -> int | None:
    if not PIL_AVAILABLE:
        return None
    target = name.strip().lower().replace("_", "").replace(" ", "")
    for tag_id, tag_name in ExifTags.TAGS.items():
        if str(tag_name).lower().replace("_", "").replace(" ", "") == target:
            return tag_id
    return None


def _parse_gps(value: str) -> tuple[float, float]:
    parts = [p.strip() for p in re.split(r"[, ]+", value.strip()) if p.strip()]
    if len(parts) != 2:
        raise ValueError("GPS must be formatted as LAT,LON (decimal degrees)")
    lat, lon = float(parts[0]), float(parts[1])
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        raise ValueError("GPS latitude must be within [-90, 90] and longitude within [-180, 180]")
    return lat, lon


def _decimal_to_dms(value: float):
    value = abs(value)
    degrees = int(value)
    minutes_float = (value - degrees) * 60
    minutes = int(minutes_float)
    seconds = (minutes_float - minutes) * 60
    return (
        IFDRational(degrees, 1),
        IFDRational(minutes, 1),
        IFDRational(round(seconds * 10000), 10000),
    )


def _prepare_exif(src: Path, options: SetOptions) -> Any:
    with Image.open(src) as image:
        raw_exif = image.info.get("exif")
        if raw_exif is None:
            try:
                raw_exif = image.getexif().tobytes()
            except Exception:
                raw_exif = None
        exif = Image.Exif()
        if raw_exif:
            with contextlib.suppress(Exception):
                exif.load(raw_exif)
    for raw_key, value in options.exif.items():
        tag_id = _exif_tag_id(raw_key)
        if tag_id is None:
            raise RuntimeError(f"unknown EXIF tag: {raw_key}")
        if tag_id in {274, 282, 283, 296, 531, 40961, 40962, 40963}:
            try:
                exif[tag_id] = int(value)
            except ValueError as exc:
                raise RuntimeError(f"EXIF {raw_key} must be an integer: {value!r}") from exc
        else:
            exif[tag_id] = value
    for raw_key in options.remove_exif:
        tag_id = _exif_tag_id(raw_key)
        if tag_id is None:
            raise RuntimeError(f"unknown EXIF tag: {raw_key}")
        if tag_id in exif:
            del exif[tag_id]
    if options.gps is not None:
        lat, lon = options.gps
        gps_ifd: dict[int, Any] = {
            1: "N" if lat >= 0 else "S",
            2: _decimal_to_dms(lat),
            3: "E" if lon >= 0 else "W",
            4: _decimal_to_dms(lon),
        }
        exif[34853] = gps_ifd
    return exif


def _splice_jpeg_exif(src: Path, dst: Path, exif_bytes: bytes) -> None:
    from rattlescan.cleaners.image import _parse_jpeg

    data = src.read_bytes()
    segments, trailing = _parse_jpeg(data)
    payload = exif_bytes if exif_bytes.startswith(b"Exif\x00\x00") else b"Exif\x00\x00" + exif_bytes
    if len(payload) + 2 > 0xFFFF:
        raise RuntimeError("EXIF payload too large for a JPEG APP1 segment")
    app1 = b"\xff\xe1" + (len(payload) + 2).to_bytes(2, "big") + payload
    kept = []
    for marker, raw, seg_payload in segments:
        if marker == 0xE1 and seg_payload.startswith(b"Exif\x00\x00"):
            continue
        kept.append((marker, raw, seg_payload))
    insert_at = 0
    while insert_at < len(kept) and kept[insert_at][0] == 0xE0:
        insert_at += 1
    kept.insert(insert_at, (0xE1, app1, b""))
    result = bytearray(b"\xff\xd8")
    for _, raw, _ in kept:
        result.extend(raw)
    result.extend(trailing)
    dst.write_bytes(bytes(result))


def _splice_png_exif(src: Path, dst: Path, exif_bytes: bytes) -> None:
    from rattlescan.cleaners.image import _png_chunk, _strip_png_chunks

    data = src.read_bytes()
    chunks = _strip_png_chunks(data)
    payload = exif_bytes[6:] if exif_bytes.startswith(b"Exif\x00\x00") else exif_bytes
    result = bytearray(b"\x89PNG\r\n\x1a\n")
    inserted = False
    for chunk_type, chunk_data in chunks:
        if chunk_type == b"__TRAILING__":
            continue
        if chunk_type == b"eXIf":
            continue
        result.extend(_png_chunk(chunk_type, chunk_data))
        if chunk_type == b"IHDR" and not inserted:
            result.extend(_png_chunk(b"eXIf", payload))
            inserted = True
    dst.write_bytes(bytes(result))


def _set_image(path: Path, options: SetOptions) -> list[str]:
    if not PIL_AVAILABLE:
        raise RuntimeError("Pillow is not installed")
    detection = detect_file(path)
    if not options.exif and not options.remove_exif and options.gps is None:
        return []
    changes: list[str] = []
    exif = _prepare_exif(path, options)
    exif_bytes = exif.tobytes()
    for raw_key, value in options.exif.items():
        changes.append(f"EXIF {raw_key} = {value!r}")
    changes.extend(f"EXIF {raw_key} removed" for raw_key in options.remove_exif)
    if options.gps is not None:
        changes.append(f"GPS = {options.gps[0]:.6f}, {options.gps[1]:.6f}")

    fmt = detection.format_id or ""
    suffix = path.suffix.lower()
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        if fmt == "jpeg" or suffix in {".jpg", ".jpeg"}:
            _splice_jpeg_exif(path, tmp_path, exif_bytes)
            method = "lossless APP1 segment replacement"
        elif fmt == "png" or suffix == ".png":
            _splice_png_exif(path, tmp_path, exif_bytes)
            method = "lossless eXIf chunk replacement"
        else:
            with Image.open(path) as image:
                image.load()
                image_format = image.format or "PNG"
                save_kwargs: dict[str, Any] = {"exif": exif_bytes}
                if image_format == "PNG":
                    save_kwargs["pnginfo"] = None
                image.save(tmp_path, format=image_format, **save_kwargs)
            method = f"Pillow re-encode ({image_format})"
        mode = stat.S_IMODE(path.stat().st_mode)
        os.chmod(tmp_path, mode)
        with tmp_path.open("r+b") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    changes.append(f"written via {method}")
    return changes


def set_metadata(path: str | Path, options: SetOptions) -> list[str]:
    path = Path(path)
    try:
        st = path.lstat()
    except FileNotFoundError:
        raise FileNotFoundError(f"not found: {path}") from None
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError("refusing to follow symlink while editing metadata")
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError("refusing to edit non-regular file (directory/FIFO/device/socket)")
    detection = None
    if options.has_embedded_changes:
        detection = detect_file(path)
        format_id = detection.format_id or ""
        family = detection.family
        image_tags_requested = family == "image" and bool(options.tags or options.remove_tags)
        if image_tags_requested:
            raise RuntimeError(
                "use --exif for image metadata; --tag applies to audio/PDF/office files"
            )
        supported = (
            family in {"audio", "video"}
            or family == "pdf"
            or format_id == "pdf"
            or (
                family == "document"
                and (
                    format_id in {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}
                    or (detection.mime or "").startswith("application/vnd.openxmlformats")
                )
            )
            or family == "image"
        )
        if not supported:
            raise RuntimeError(
                f"no embedded metadata editor for {detection.mime or format_id or family}; "
                "filesystem metadata options still work"
            )

    changes: list[str] = []
    if options.has_filesystem_changes:
        changes.extend(_set_filesystem(path, options))
    if options.has_embedded_changes:
        assert detection is not None
        format_id = detection.format_id or ""
        family = detection.family
        if family in {"audio", "video"}:
            audio_changes: list[str] = []
            _atomic_rewrite(
                path,
                lambda tmp: audio_changes.extend(
                    _set_audio(tmp, options.tags, options.remove_tags)
                ),
            )
            changes.extend(audio_changes)
        elif family == "pdf" or format_id == "pdf":
            changes.extend(_set_pdf(path, options.tags, options.remove_tags))
        elif family == "document":
            changes.extend(_set_office_ooxml(path, options.tags, options.remove_tags))
        else:
            changes.extend(_set_image(path, options))
    return changes
