"""Image metadata: raster (EXIF/XMP/IPTC/ICC) and SVG."""

from __future__ import annotations

import io
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

try:
    from PIL import ExifTags, Image, ImageCms, UnidentifiedImageError

    PIL_AVAILABLE = True
except ImportError:  # pragma: no cover - Pillow is a declared dependency
    Image = None  # type: ignore[assignment]
    ExifTags = None  # type: ignore[assignment]
    ImageCms = None  # type: ignore[assignment]
    UnidentifiedImageError = Exception  # type: ignore[assignment,misc]
    PIL_AVAILABLE = False

ORIENTATION_NAMES = {
    1: "normal",
    2: "mirrored horizontally",
    3: "rotated 180°",
    4: "mirrored vertically",
    5: "mirrored horizontally and rotated 270°",
    6: "rotated 90° clockwise",
    7: "mirrored horizontally and rotated 90°",
    8: "rotated 270° clockwise",
}


def _to_float(value: Any) -> float | None:
    try:
        if (
            isinstance(value, tuple)
            and len(value) == 2
            and all(isinstance(v, int | float) for v in value)
        ):
            return value[0] / value[1] if value[1] else float(value[0])
        return float(value)
    except TypeError, ValueError, ZeroDivisionError:
        return None


def _rational_tuple_to_float(values: Any) -> float | None:
    """Convert GPS coordinate forms into decimal degrees.

    Accepts a single rational ``(numerator, denominator)``, a sequence of
    rationals, or degrees/minutes/seconds values.
    """
    if (
        isinstance(values, tuple)
        and len(values) == 2
        and all(isinstance(v, int | float) for v in values)
    ):
        return _to_float(values)
    try:
        items = list(values)
    except TypeError:
        return _to_float(values)
    floats: list[float] = []
    for item in items:
        converted = _to_float(item)
        if converted is None:
            return None
        floats.append(converted)
    if len(floats) == 3:
        return floats[0] + floats[1] / 60.0 + floats[2] / 3600.0
    if len(floats) == 2:
        # A single rational represented as a two-element list.
        return floats[0] / floats[1] if floats[1] else None
    if len(floats) == 1:
        return floats[0]
    return None


def _decode_gps(gps: dict[Any, Any]) -> dict[str, Any]:
    decoded: dict[str, Any] = {}
    lat = _rational_tuple_to_float(gps.get(2)) if gps.get(2) is not None else None
    lon = _rational_tuple_to_float(gps.get(4)) if gps.get(4) is not None else None
    lat_ref = gps.get(1)
    lon_ref = gps.get(3)
    if lat is not None and lon is not None:
        if isinstance(lat_ref, bytes):
            lat_ref = lat_ref.decode("ascii", errors="ignore")
        if isinstance(lon_ref, bytes):
            lon_ref = lon_ref.decode("ascii", errors="ignore")
        if lat_ref == "S":
            lat = -lat
        if lon_ref == "W":
            lon = -lon
        decoded["lat"] = round(lat, 7)
        decoded["lon"] = round(lon, 7)
        decoded["decimal"] = f"{lat:.6f}, {lon:.6f}"
    altitude = _to_float(gps.get(6)) if gps.get(6) is not None else None
    if altitude is not None and gps.get(5) == 1:
        altitude = -altitude
    if altitude is not None:
        decoded["altitude_m"] = round(altitude, 2)
    if gps.get(29):
        decoded["date_stamp"] = str(gps.get(29))
    return decoded


def _clean_exif_value(value: Any) -> Any:
    if isinstance(value, bytes):
        if len(value) <= 120:
            text = value.decode("utf-8", errors="ignore").strip("\x00")
            if text and all(ch.isprintable() or ch in "\t\n\r" for ch in text):
                return text
        return f"<binary, {len(value)} bytes>"
    if isinstance(value, tuple):
        converted = [_clean_exif_value(v) for v in value]
        if all(isinstance(v, int | float) for v in converted):
            return tuple(round(v, 4) if isinstance(v, float) else v for v in converted)
        return converted
    if isinstance(value, str) and len(value) > 200:
        return value[:200] + "..."
    return value


def _extract_raster(path: Path, section: Section) -> None:
    if not PIL_AVAILABLE:
        section.add("Pillow", "not installed - image metadata unavailable")
        return
    try:
        with Image.open(path) as image:
            section.add("Format", image.format or "unknown")
            section.add("Mode", image.mode)
            width, height = image.size
            section.add("Dimensions", f"{width} x {height} pixels")
            section.add("Megapixels", f"{(width * height) / 1_000_000:.2f} MP")
            if width and height:
                section.add("Aspect Ratio", f"{width / height:.4f}:1")
            frames = getattr(image, "n_frames", 1)
            section.add("Frames", frames)
            if frames > 1:
                section.add("Animated", "yes")
                try:
                    loop = image.info.get("loop")
                    if loop is not None:
                        section.add("Animation Loop", loop)
                except Exception:
                    pass

            info = image.info or {}
            for key, value in info.items():
                if key in {"exif", "icc_profile", "xmp", "photoshop", "XML:com.adobe.xmp"}:
                    continue
                if isinstance(value, bytes):
                    if key.lower() == "comment":
                        text = value.decode("utf-8", errors="replace").strip("\x00")
                        if len(text) > 500:
                            text = text[:500] + "..."
                        section.add("Comment", text)
                    continue
                if isinstance(value, str | int | float | tuple | list | bool | type(None)):
                    label = "Comment" if key.lower() == "comment" else f"Info: {key}"
                    section.add(label, value)

            icc = info.get("icc_profile")
            if icc:
                description = None
                if ImageCms is not None:
                    try:
                        profile = ImageCms.ImageCmsProfile(io.BytesIO(icc))
                        description = ImageCms.getProfileDescription(profile).strip()
                    except Exception:
                        description = None
                section.add(
                    "ICC Profile",
                    f"{len(icc):,} bytes" + (f" - {description}" if description else ""),
                )
            else:
                section.add("ICC Profile", "none")

            exif_bytes = info.get("exif")
            if isinstance(exif_bytes, bytes):
                if b"\xff\xd8\xff" in exif_bytes:
                    section.warn("EXIF Thumbnail", "embedded JPEG thumbnail present")
                section.add("EXIF Data Size", f"{len(exif_bytes):,} bytes")

            png_text = getattr(image, "text", None)
            if png_text:
                for key, value in png_text.items():
                    text = str(value)
                    if len(text) > 300:
                        text = text[:300] + "..."
                    section.add(f"PNG Text: {key}", text)

            xmp_present = bool(info.get("xmp") or info.get("XML:com.adobe.xmp"))
            if not xmp_present:
                try:
                    raw = path.read_bytes()[: 1024 * 1024]
                    xmp_present = b"<x:xmpmeta" in raw or b"http://ns.adobe.com/xap/1.0/" in raw
                except OSError:
                    pass
            if xmp_present:
                raw_xmp = info.get("xmp") or info.get("XML:com.adobe.xmp") or b""
                size = len(raw_xmp) if isinstance(raw_xmp, bytes | str) else 0
                section.add("XMP Metadata", f"present{f' ({size:,} bytes)' if size else ''}")
                text_xmp = (
                    raw_xmp.decode("utf-8", errors="replace")
                    if isinstance(raw_xmp, bytes)
                    else str(raw_xmp)
                )
                creator_tool = re.search(r"xmp:CreatorTool[^>]*>([^<]+)<", text_xmp)
                if creator_tool:
                    section.add("XMP CreatorTool", creator_tool.group(1).strip())
                creator = re.search(
                    r"dc:creator[^>]*>.*?<rdf:li[^>]*>([^<]+)<", text_xmp, re.DOTALL
                )
                if creator:
                    section.add("XMP Creator", creator.group(1).strip())

            try:
                exif = image.getexif()
            except Exception as exc:
                section.add("EXIF Status", f"unreadable ({exc})")
                exif = None

            if exif is None:
                return
            if not len(exif):
                section.add("EXIF Status", "no EXIF tags")
                return

            # Combined standard EXIF IFD plus the dedicated Exif sub-IFD.
            combined: dict[int, Any] = dict(exif.items())
            try:
                exif_ifd = exif.get_ifd(ExifTags.IFD.Exif)
                combined.update(dict(exif_ifd.items()))
            except Exception:
                pass

            gps_raw: dict[Any, Any] = {}
            gps_named: dict[str, Any] = {}
            try:
                raw_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
                if raw_ifd:
                    gps_raw = dict(raw_ifd)
                    gps_named = {str(ExifTags.GPSTAGS.get(k, k)): v for k, v in gps_raw.items()}
            except Exception:
                pass

            for tag_id, value in combined.items():
                tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                if tag == "GPSInfo":
                    continue
                cleaned = _clean_exif_value(value)
                if cleaned in (None, "", (), []):
                    continue
                section.add(f"EXIF: {tag}", cleaned)
                if tag == "Orientation":
                    try:
                        orientation = int(value)
                    except TypeError, ValueError:
                        orientation = None
                    if orientation in ORIENTATION_NAMES:
                        section.add("Orientation Meaning", ORIENTATION_NAMES[orientation])
                    if orientation not in (None, 1):
                        section.add(
                            "Orientation Note",
                            "pixels are stored rotated; metadata cleaning must preserve or bake orientation",
                        )

            for key, value in gps_named.items():
                if key == "GPSVersionID":
                    section.add("EXIF GPS: Version", _clean_exif_value(value))
                    continue
                section.add(f"EXIF GPS: {key}", _clean_exif_value(value))
            decoded = _decode_gps(gps_raw)
            if "decimal" in decoded:
                section.warn(
                    "GPS Coordinates",
                    decoded["decimal"],
                    "Precise location embedded in image metadata",
                )
                if "altitude_m" in decoded:
                    section.add("GPS Altitude", f"{decoded['altitude_m']} m")
            elif gps_raw:
                section.add("GPS Coordinates", "GPS tags present but could not be decoded")
    except UnidentifiedImageError:
        section.add("Image Parser", "Pillow could not identify this raster image")
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Image metadata extraction failed: {exc}", "warning")


def _extract_svg(path: Path, section: Section) -> None:
    section.add("Format", "SVG (XML vector image)")
    try:
        tree = ET.parse(path)
    except (ET.ParseError, OSError) as exc:
        section.add("SVG Parse", f"failed: {exc}")
        return
    root = tree.getroot()
    for key in ("width", "height", "viewBox", "preserveAspectRatio", "version"):
        if key in root.attrib:
            section.add(f"SVG {key}", root.attrib[key])
    element_counts: dict[str, int] = {}
    scripts = 0
    metadata_texts: list[str] = []
    external_refs: list[str] = []
    for element in root.iter():
        local = element.tag.rsplit("}", 1)[-1] if isinstance(element.tag, str) else str(element.tag)
        element_counts[local] = element_counts.get(local, 0) + 1
        if local == "script":
            scripts += 1
        elif local == "metadata" and element.text and element.text.strip():
            metadata_texts.append(element.text.strip()[:400])
        for attr_name, attr_value in element.attrib.items():
            if (
                attr_name.endswith("href")
                and isinstance(attr_value, str)
                and re.match(r"^[a-zA-Z]+://", attr_value)
            ):
                external_refs.append(attr_value)
    section.add("SVG Elements", element_counts)
    if scripts:
        section.warn("Embedded Scripts", f"{scripts} <script> element(s) present")
    if metadata_texts:
        section.add("SVG Metadata", " | ".join(metadata_texts).replace("\n", " ")[:500])
    if external_refs:
        section.warn("External References", ", ".join(dict.fromkeys(external_refs)))


def extract_image(path: Path, ctx: ScanContext) -> Section | None:
    mime = (ctx.mime or "").lower()
    is_svg = mime == "image/svg+xml" or path.suffix.lower() == ".svg"
    if not is_svg and ctx.family != "image":
        return None
    section = Section("Image Metadata", source="image")
    if is_svg:
        _extract_svg(path, section)
    else:
        _extract_raster(path, section)
    return section


register("image", extract_image, "raster image info, EXIF/GPS/XMP/ICC and SVG metadata")
