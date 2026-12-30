"""Image metadata cleaners (lossless JPEG/PNG/WebP plus Pillow fallback)."""

from __future__ import annotations

import io
import struct
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

from rattlescan.cleaners import StripOptions, StripResult

try:
    from PIL import Image

    PIL_AVAILABLE = True
except ImportError:  # pragma: no cover
    Image = None  # type: ignore[assignment]
    PIL_AVAILABLE = False

JPEG_STANDALONE = {0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8}


def _get_orientation(src: Path) -> int | None:
    if not PIL_AVAILABLE:
        return None
    try:
        with Image.open(src) as image:
            return int(image.getexif().get(274, 1))
    except Exception:
        return None


def _minimal_exif_app1(orientation: int) -> bytes:
    exif = Image.Exif()
    exif[274] = orientation
    payload = exif.tobytes()
    if not payload.startswith(b"Exif\x00\x00"):
        payload = b"Exif\x00\x00" + payload
    return b"\xff\xe1" + struct.pack(">H", len(payload) + 2) + payload


def _parse_jpeg(data: bytes) -> tuple[list[tuple[int, bytes, bytes]], bytes]:
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        raise ValueError("not a JPEG file")
    i = 2
    segments: list[tuple[int, bytes, bytes]] = []
    found_eoi = False
    while i < len(data):
        if data[i] != 0xFF:
            raise ValueError(f"expected JPEG marker at offset {i}")
        start = i
        while i < len(data) and data[i] == 0xFF:
            i += 1
        if i >= len(data):
            raise ValueError("truncated JPEG marker")
        marker = data[i]
        i += 1
        if marker == 0x00:
            raise ValueError("invalid JPEG marker 0x00")
        if marker == 0xD9:
            segments.append((marker, data[start:i], b""))
            found_eoi = True
            break
        if marker in JPEG_STANDALONE:
            segments.append((marker, data[start:i], b""))
            continue
        if i + 2 > len(data):
            raise ValueError("truncated JPEG segment length")
        length = int.from_bytes(data[i : i + 2], "big")
        if length < 2 or i + length > len(data):
            raise ValueError("invalid JPEG segment length")
        payload = data[i + 2 : i + length]
        if marker == 0xDA:
            # Entropy-coded data follows the SOS header until a real marker.
            i += length
            while i < len(data):
                if data[i] == 0xFF:
                    if i + 1 >= len(data):
                        break
                    nxt = data[i + 1]
                    if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                        i += 1
                        continue
                    break
                i += 1
            segments.append((marker, data[start:i], payload))
            continue
        i += length
        segments.append((marker, data[start:i], payload))
    if not found_eoi:
        raise ValueError("JPEG missing EOI marker")
    trailing = data[i:]
    return segments, trailing


def _clean_jpeg(src: Path, out: Path, options: StripOptions) -> StripResult:
    data = src.read_bytes()
    segments, trailing = _parse_jpeg(data)
    orientation = _get_orientation(src) if options.keep_orientation else None
    kept: list[tuple[int, bytes, bytes]] = []
    removed: dict[str, int] = {}
    for marker, raw, payload in segments:
        if marker == 0xE1:
            removed["APP1 (EXIF/XMP)"] = removed.get("APP1 (EXIF/XMP)", 0) + 1
            continue
        if marker == 0xE2:
            is_icc = payload.startswith(b"ICC_PROFILE\x00")
            if is_icc and options.keep_icc:
                kept.append((marker, raw, payload))
            else:
                label = "APP2 (ICC)" if is_icc else "APP2 (other)"
                removed[label] = removed.get(label, 0) + 1
            continue
        if 0xE3 <= marker <= 0xED or marker == 0xEF:
            removed[f"APP{marker - 0xE0}"] = removed.get(f"APP{marker - 0xE0}", 0) + 1
            continue
        if marker == 0xFE:
            removed["COM"] = removed.get("COM", 0) + 1
            continue
        kept.append((marker, raw, payload))

    if orientation not in (None, 0, 1):
        insert_at = 0
        while insert_at < len(kept) and kept[insert_at][0] == 0xE0:
            insert_at += 1
        raw_exif = _minimal_exif_app1(orientation)
        kept.insert(insert_at, (0xE1, raw_exif, b""))

    result = bytearray(b"\xff\xd8")
    for _, raw, _ in kept:
        result.extend(raw)
    details = []
    if removed:
        details.append(
            "Removed: " + ", ".join(f"{label} x{count}" for label, count in sorted(removed.items()))
        )
    if orientation not in (None, 0, 1):
        details.append(f"Preserved EXIF Orientation={orientation} as minimal metadata")
    if trailing:
        if options.strip_embedded:
            details.append(f"Removed {len(trailing):,} trailing bytes after EOI")
        else:
            result.extend(trailing)
            details.append(
                f"Preserved {len(trailing):,} trailing bytes after EOI (use --strip-embedded to remove)"
            )

    if PIL_AVAILABLE:
        with Image.open(io.BytesIO(bytes(result))) as verify:
            verify.verify()
    out.write_bytes(bytes(result))
    return StripResult(
        True, "jpeg", "JPEG metadata stripped losslessly", "lossless segment filtering", details
    )


def _strip_png_chunks(data: bytes) -> list[tuple[bytes, bytes]]:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    chunks: list[tuple[bytes, bytes]] = []
    offset = 8
    found_iend = False
    while offset + 12 <= len(data):
        length = int.from_bytes(data[offset : offset + 4], "big")
        chunk_type = data[offset + 4 : offset + 8]
        end = offset + 12 + length
        if end > len(data):
            raise ValueError("truncated PNG chunk")
        chunk_data = data[offset + 8 : offset + 8 + length]
        crc_expected = int.from_bytes(data[offset + 8 + length : end], "big")
        if zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF != crc_expected:
            raise ValueError(f"PNG CRC mismatch in chunk {chunk_type!r}")
        chunks.append((chunk_type, chunk_data))
        offset = end
        if chunk_type == b"IEND":
            found_iend = True
            break
    if not found_iend:
        raise ValueError("PNG missing IEND chunk")
    trailing = data[offset:]
    if trailing:
        chunks.append((b"__TRAILING__", trailing))
    return chunks


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    return (
        len(data).to_bytes(4, "big")
        + chunk_type
        + data
        + (zlib.crc32(chunk_type + data) & 0xFFFFFFFF).to_bytes(4, "big")
    )


def _clean_png(src: Path, out: Path, options: StripOptions) -> StripResult:
    data = src.read_bytes()
    chunks = _strip_png_chunks(data)
    orientation = _get_orientation(src) if options.keep_orientation else None
    drop_types = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME"}
    if not options.keep_icc:
        drop_types.add(b"iCCP")
    removed: dict[str, int] = {}
    kept: list[tuple[bytes, bytes]] = []
    trailing = b""
    for chunk_type, chunk_data in chunks:
        if chunk_type == b"__TRAILING__":
            trailing = chunk_data
            continue
        if chunk_type in drop_types:
            label = chunk_type.decode("ascii")
            removed[label] = removed.get(label, 0) + 1
            continue
        kept.append((chunk_type, chunk_data))
    if orientation not in (None, 0, 1):
        exif = Image.Exif()
        exif[274] = orientation
        payload = exif.tobytes()
        if payload.startswith(b"Exif\x00\x00"):
            payload = payload[6:]
        kept.insert(1, (b"eXIf", payload))

    result = bytearray(b"\x89PNG\r\n\x1a\n")
    for chunk_type, chunk_data in kept:
        result.extend(_png_chunk(chunk_type, chunk_data))
    details = []
    if removed:
        details.append(
            "Removed: " + ", ".join(f"{label} x{count}" for label, count in sorted(removed.items()))
        )
    if orientation not in (None, 0, 1):
        details.append(f"Preserved EXIF Orientation={orientation} in eXIf chunk")
    if trailing:
        if options.strip_embedded:
            details.append(f"Removed {len(trailing):,} trailing bytes after IEND")
        else:
            result.extend(trailing)
            details.append(
                f"Preserved {len(trailing):,} trailing bytes after IEND (use --strip-embedded to remove)"
            )
    if PIL_AVAILABLE:
        with Image.open(io.BytesIO(bytes(result))) as verify:
            verify.verify()
    out.write_bytes(bytes(result))
    return StripResult(
        True, "png", "PNG metadata chunks stripped losslessly", "lossless chunk filtering", details
    )


def _clean_webp(src: Path, out: Path, options: StripOptions) -> StripResult:
    data = src.read_bytes()
    if len(data) < 12 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        raise ValueError("not a WebP file")
    riff_size = struct.unpack_from("<I", data, 4)[0]
    body = data[12 : 8 + riff_size]
    trailing = data[8 + riff_size :]
    chunks: list[tuple[bytes, bytes]] = []
    offset = 0
    while offset + 8 <= len(body):
        fourcc = body[offset : offset + 4]
        size = struct.unpack_from("<I", body, offset + 4)[0]
        start = offset + 8
        end = start + size
        if end > len(body):
            raise ValueError("truncated WebP chunk")
        chunks.append((fourcc, body[start:end]))
        offset = end + (size & 1)
    removed: dict[str, int] = {}
    kept: list[tuple[bytes, bytes]] = []
    for fourcc, payload in chunks:
        if fourcc in {b"EXIF", b"XMP "}:
            label = fourcc.decode("ascii").strip()
            removed[label] = removed.get(label, 0) + 1
            continue
        if fourcc == b"ICCP" and not options.keep_icc:
            removed["ICCP"] = removed.get("ICCP", 0) + 1
            continue
        kept.append((fourcc, payload))
    # Update VP8X feature flags if present.
    updated: list[tuple[bytes, bytes]] = []
    for fourcc, payload in kept:
        if fourcc == b"VP8X" and len(payload) >= 1:
            flags = payload[0]
            flags &= ~0x08  # EXIF
            flags &= ~0x04  # XMP
            if not options.keep_icc:
                flags &= ~0x20  # ICC
            payload = bytes([flags]) + payload[1:]
        updated.append((fourcc, payload))
    kept = updated
    new_body = bytearray(b"WEBP")
    for fourcc, payload in kept:
        new_body.extend(fourcc)
        new_body.extend(struct.pack("<I", len(payload)))
        new_body.extend(payload)
        if len(payload) & 1:
            new_body.append(0)
    result = bytearray(b"RIFF")
    result.extend(struct.pack("<I", len(new_body)))
    result.extend(new_body)
    details = []
    if removed:
        details.append(
            "Removed: " + ", ".join(f"{label} x{count}" for label, count in sorted(removed.items()))
        )
    if trailing:
        if options.strip_embedded:
            details.append(f"Removed {len(trailing):,} trailing bytes after RIFF data")
        else:
            result.extend(trailing)
            details.append(
                f"Preserved {len(trailing):,} trailing bytes (use --strip-embedded to remove)"
            )
    if PIL_AVAILABLE:
        with Image.open(io.BytesIO(bytes(result))) as verify:
            verify.verify()
    out.write_bytes(bytes(result))
    return StripResult(
        True,
        "webp",
        "WebP metadata chunks stripped losslessly",
        "lossless RIFF chunk filtering",
        details,
    )


def _clean_svg(src: Path, out: Path, options: StripOptions) -> StripResult:
    tree = ET.parse(src)
    root = tree.getroot()
    removed = 0
    for parent in root.iter():
        for child in list(parent):
            local = child.tag.rsplit("}", 1)[-1] if isinstance(child.tag, str) else ""
            if local == "metadata":
                parent.remove(child)
                removed += 1
    # Strip common editor namespace attributes (Inkscape/Sodipodi) while keeping SVG semantics.
    editor_namespaces = (
        "http://www.inkscape.org/namespaces/inkscape",
        "http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd",
        "http://www.bohemiancoding.com/sketch/ns",
    )
    for element in root.iter():
        for attr in list(element.attrib):
            if attr.startswith("{") and any(ns in attr for ns in editor_namespaces):
                del element.attrib[attr]
    tree.write(out, encoding="utf-8", xml_declaration=True)
    details = [f"Removed {removed} <metadata> element(s) and editor namespace attributes"]
    return StripResult(
        True, "svg", "SVG metadata stripped", "XML element/attribute filtering", details
    )


def _clean_pillow(src: Path, out: Path, options: StripOptions, fmt: str) -> StripResult:
    if not PIL_AVAILABLE:
        return StripResult(False, fmt.lower(), "Pillow is not installed")
    with Image.open(src) as image:
        image.load()
        frames = []
        durations = []
        disposals = []
        loop = image.info.get("loop")
        transparency = image.info.get("transparency")
        background = image.info.get("background")
        frame_count = getattr(image, "n_frames", 1)
        for index in range(frame_count):
            image.seek(index)
            frame = image.copy()
            # Keep only the per-frame state needed to preserve rendering;
            # drop EXIF/XMP/comments/ICC and other ancillary metadata.
            frame.info = {}
            if index == 0:
                if transparency is not None:
                    frame.info["transparency"] = transparency
                if background is not None:
                    frame.info["background"] = background
            frames.append(frame)
            durations.append(image.info.get("duration", 100))
            disposal = getattr(image, "disposal_method", None)
            if disposal is None:
                disposal = image.info.get("disposal")
            if disposal is not None:
                disposals.append(int(disposal))
        if len(frames) > 1 and fmt in {"GIF", "WEBP", "TIFF"}:
            save_kwargs: dict[str, object] = {
                "save_all": True,
                "append_images": frames[1:],
            }
            if fmt == "GIF":
                save_kwargs["duration"] = durations
                if loop is not None:
                    save_kwargs["loop"] = loop
                if len(disposals) == len(frames):
                    save_kwargs["disposal"] = (
                        disposals[0] if len(set(disposals)) == 1 else disposals
                    )
                save_kwargs["optimize"] = False
            elif fmt == "WEBP":
                save_kwargs["duration"] = durations
                if loop is not None:
                    save_kwargs["loop"] = loop
            frames[0].save(out, format=fmt, **save_kwargs)
        else:
            frames[0].save(out, format=fmt)
    return StripResult(
        True,
        fmt.lower(),
        f"{fmt} metadata stripped via Pillow re-encode",
        "Pillow re-encode (metadata dropped; pixel data preserved)",
        ["Container-level extensions/comments were not copied"],
    )


def clean_image(src: Path, out: Path, options: StripOptions, format_id: str) -> StripResult:
    if format_id == "jpeg":
        try:
            return _clean_jpeg(src, out, options)
        except ValueError as exc:
            if PIL_AVAILABLE:
                result = _clean_pillow(src, out, options, "JPEG")
                result.method = "Pillow re-encode fallback"
                result.details.append(
                    f"Lossless parser failed ({exc}); re-encoded at Pillow defaults"
                )
                return result
            return StripResult(False, "jpeg", f"JPEG parse error: {exc}")
    if format_id == "png":
        return _clean_png(src, out, options)
    if format_id == "webp":
        return _clean_webp(src, out, options)
    if format_id == "svg":
        try:
            return _clean_svg(src, out, options)
        except (ET.ParseError, OSError) as exc:
            return StripResult(False, "svg", f"SVG parse error: {exc}")
    fmt = {
        "gif": "GIF",
        "bmp": "BMP",
        "tiff": "TIFF",
        "ico": "ICO",
        "psd": "PSD",
        "avif": "AVIF",
        "heic": "HEIF",
    }.get(format_id, "PNG")
    return _clean_pillow(src, out, options, fmt)
