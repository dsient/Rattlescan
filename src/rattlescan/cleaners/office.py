"""Metadata stripping for OOXML, OpenDocument and EPUB packages."""

from __future__ import annotations

import contextlib
import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree as ET

from rattlescan.cleaners import StripOptions, StripResult
from rattlescan.extractors.office import _read_zip_member

BLANK_CORE = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    b'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
    b'xmlns:dcmitype="http://purl.org/dc/dcmitype/" '
    b'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>'
)
BLANK_APP = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" '
    b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>'
)
BLANK_CUSTOM = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties" '
    b'xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>'
)
BLANK_ODF_META = (
    b'<?xml version="1.0" encoding="UTF-8"?>\n'
    b'<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
    b'xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0" office:version="1.3">'
    b"<office:meta/></office:document-meta>"
)
FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)
AUTHOR_ATTR_RE = re.compile(rb'\s+(?:w:)?(?:author|initials|date|rsid\w*)="[^"]*"')
AUTHOR_ELEMENT_RE = re.compile(rb"(<(?:\w+:)?author>)[^<]*(</(?:\w+:)?author>)")
PERSON_ATTR_RE = re.compile(rb'(\s(?:displayName|userId|providerId|initials)=")[^"]*(")')


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _normalized_zip_info(original: zipfile.ZipInfo) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(original.filename, date_time=FIXED_ZIP_TIME)
    info.compress_type = (
        original.compress_type
        if original.compress_type
        in {
            zipfile.ZIP_STORED,
            zipfile.ZIP_DEFLATED,
            zipfile.ZIP_BZIP2,
            zipfile.ZIP_LZMA,
        }
        else zipfile.ZIP_DEFLATED
    )
    info.external_attr = original.external_attr
    info.create_system = original.create_system
    info.comment = b""
    info.extra = b""
    return info


def _rewrite_zip(src: Path, out: Path, transform) -> list[str]:
    details: list[str] = []
    with zipfile.ZipFile(src) as source, zipfile.ZipFile(out, "w") as target:
        target.comment = b""
        for info in source.infolist():
            name = info.filename
            if info.flag_bits & 0x1:
                raise ValueError(f"encrypted ZIP entry not supported: {name}")
            replacement, drop = transform(name, source, info, details)
            if drop:
                continue
            new_info = _normalized_zip_info(info)
            data = replacement if replacement is not None else source.read(name)
            target.writestr(new_info, data)
    return details


def _filter_relationships(data: bytes, drop_substrings: tuple[str, ...]) -> bytes:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return data
    namespace = root.tag.split("}", 1)[0].lstrip("{") if "}" in root.tag else ""
    if namespace:
        ET.register_namespace("", namespace)
    removed = 0
    for rel in list(root):
        target = rel.attrib.get("Target", "")
        if any(fragment.lower() in target.lower() for fragment in drop_substrings):
            root.remove(rel)
            removed += 1
    if not removed:
        return data
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _sanitize_epub_opf(data: bytes) -> bytes:
    namespaces: list[tuple[str, str]] = []
    try:
        for _, (prefix, uri) in ET.iterparse(__import__("io").BytesIO(data), events=("start-ns",)):
            namespaces.append((prefix, uri))
    except ET.ParseError:
        return data
    for prefix, uri in namespaces:
        with contextlib.suppress(ValueError):
            ET.register_namespace(prefix, uri)
    root = ET.fromstring(data)
    metadata = None
    for element in root.iter():
        if _local(element.tag) == "metadata":
            metadata = element
            break
    if metadata is None:
        return data
    keep_locals = {"title", "language", "identifier"}
    modified_added = False
    for child in list(metadata):
        local = _local(child.tag)
        if local in keep_locals:
            continue
        if local == "meta" and child.attrib.get("property") == "dcterms:modified":
            child.text = "1970-01-01T00:00:00Z"
            modified_added = True
            continue
        metadata.remove(child)
    if not modified_added:
        meta_element = ET.SubElement(metadata, "meta")
        meta_element.set("property", "dcterms:modified")
        meta_element.text = "1970-01-01T00:00:00Z"
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _sanitize_odf_manifest(data: bytes) -> bytes:
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        return data
    namespace = root.tag.split("}", 1)[0].lstrip("{") if "}" in root.tag else ""
    if namespace:
        ET.register_namespace("", namespace)
    for parent in root.iter():
        for child in list(parent):
            full_path = next(
                (value for key, value in child.attrib.items() if _local(key) == "full-path"),
                "",
            )
            if _local(child.tag) == "file-entry" and full_path.startswith("Thumbnails/"):
                parent.remove(child)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def _transform_ooxml(name: str, source: zipfile.ZipFile, info: zipfile.ZipInfo, details: list[str]):
    lowered = name.lower()
    if lowered == "docprops/core.xml":
        details.append("Cleared docProps/core.xml (author, dates, revision, title, keywords)")
        return BLANK_CORE, False
    if lowered == "docprops/app.xml":
        details.append("Cleared docProps/app.xml (application, company, editing statistics)")
        return BLANK_APP, False
    if lowered == "docprops/custom.xml":
        details.append("Cleared docProps/custom.xml (custom document properties)")
        return BLANK_CUSTOM, False
    if lowered.startswith("docprops/thumbnail."):
        details.append(f"Removed document thumbnail {name}")
        return None, True
    if name == "_rels/.rels":
        data = _read_zip_member(source, name, 4 * 1024 * 1024)
        if data:
            filtered = _filter_relationships(data, ("thumbnail",))
            if filtered != data:
                details.append("Removed thumbnail relationship from _rels/.rels")
                return filtered, False
    if name == "word/people.xml":
        details.append("Removed word/people.xml (document contributor list)")
        return None, True
    if name == "word/_rels/document.xml.rels":
        data = _read_zip_member(source, name, 4 * 1024 * 1024)
        if data:
            filtered = _filter_relationships(data, ("people.xml",))
            if filtered != data:
                return filtered, False
    if lowered.startswith("word/") and lowered.endswith(".xml"):
        data = _read_zip_member(source, name, 64 * 1024 * 1024)
        if data:
            scrubbed = AUTHOR_ATTR_RE.sub(b"", data)
            if scrubbed != data:
                details.append(f"Scrubbed author names, dates and revision IDs from {name}")
                return scrubbed, False
    if lowered.startswith("xl/comments") and lowered.endswith(".xml"):
        data = _read_zip_member(source, name, 16 * 1024 * 1024)
        if data:
            scrubbed = AUTHOR_ELEMENT_RE.sub(rb"\1\2", data)
            if scrubbed != data:
                details.append(f"Scrubbed comment authors from {name}")
                return scrubbed, False
    if lowered == "xl/persons/person.xml":
        data = _read_zip_member(source, name, 4 * 1024 * 1024)
        if data:
            scrubbed = PERSON_ATTR_RE.sub(rb"\1\2", data)
            if scrubbed != data:
                details.append("Scrubbed Excel person identities (display names, user IDs)")
                return scrubbed, False
    return None, False


def clean_ooxml(src: Path, out: Path, options: StripOptions) -> StripResult:
    try:
        details = _rewrite_zip(src, out, _transform_ooxml)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        return StripResult(False, "ooxml", f"OOXML cleaning failed: {exc}")
    if not details:
        details.append("Normalised ZIP timestamps and removed package metadata")
    return StripResult(
        True,
        "ooxml",
        "Office document metadata stripped",
        "OOXML package rewrite",
        details,
    )


def _transform_odf(name: str, source: zipfile.ZipFile, info: zipfile.ZipInfo, details: list[str]):
    if name == "meta.xml":
        details.append("Replaced meta.xml with an empty document metadata block")
        return BLANK_ODF_META, False
    if name.startswith("Thumbnails/"):
        details.append(f"Removed document thumbnail {name}")
        return None, True
    return None, False


def clean_odf(src: Path, out: Path, options: StripOptions) -> StripResult:
    details: list[str] = []

    def transform(
        name: str, source: zipfile.ZipFile, info: zipfile.ZipInfo, details_ref: list[str]
    ):
        if name == "meta.xml":
            details_ref.append("Replaced meta.xml with an empty document metadata block")
            return BLANK_ODF_META, False
        if name.startswith("Thumbnails/"):
            details_ref.append(f"Removed document thumbnail {name}")
            return None, True
        if name == "META-INF/manifest.xml":
            data = _read_zip_member(source, name, 4 * 1024 * 1024)
            if data:
                updated = _sanitize_odf_manifest(data)
                if updated != data:
                    details_ref.append("Removed thumbnail entries from manifest.xml")
                    return updated, False
        return None, False

    try:
        details = _rewrite_zip(src, out, transform)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        return StripResult(False, "odf", f"ODF cleaning failed: {exc}")
    if not details:
        details.append("Normalised ZIP timestamps and removed package metadata")
    return StripResult(
        True, "odf", "OpenDocument metadata stripped", "ODF package rewrite", details
    )


def _transform_epub(name: str, source: zipfile.ZipFile, info: zipfile.ZipInfo, details: list[str]):
    if name == "META-INF/metadata.xml":
        details.append("Removed META-INF/metadata.xml")
        return None, True
    if name.endswith(".opf"):
        data = _read_zip_member(source, name, 8 * 1024 * 1024)
        if data:
            sanitized = _sanitize_epub_opf(data)
            details.append(f"Sanitised OPF metadata in {name}")
            return sanitized, False
    return None, False


def clean_epub(src: Path, out: Path, options: StripOptions) -> StripResult:
    try:
        details = _rewrite_zip(src, out, _transform_epub)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        return StripResult(False, "epub", f"EPUB cleaning failed: {exc}")
    if not details:
        details.append("Normalised ZIP timestamps")
    return StripResult(True, "epub", "EPUB metadata stripped", "EPUB package rewrite", details)
