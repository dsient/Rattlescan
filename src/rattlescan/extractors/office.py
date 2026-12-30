"""Office documents: OOXML (docx/xlsx/pptx), ODF, EPUB and legacy OLE."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

try:
    import olefile

    OLEFILE_AVAILABLE = True
except ImportError:  # pragma: no cover
    olefile = None  # type: ignore[assignment]
    OLEFILE_AVAILABLE = False

OOXML_FORMATS = {"docx", "docm", "xlsx", "xlsm", "pptx", "pptm"}
MAX_XML_SIZE = 16 * 1024 * 1024

CORE_LABELS = {
    "title": "Title",
    "subject": "Subject",
    "creator": "Author",
    "keywords": "Keywords",
    "description": "Comments",
    "lastModifiedBy": "Last Modified By",
    "revision": "Revision",
    "created": "Created",
    "modified": "Modified",
    "category": "Category",
    "contentStatus": "Content Status",
    "lastPrinted": "Last Printed",
    "language": "Language",
    "identifier": "Identifier",
    "version": "Version",
}

APP_LABELS = {
    "Application": "Application",
    "AppVersion": "Application Version",
    "Company": "Company",
    "Manager": "Manager",
    "Template": "Template",
    "TotalTime": "Total Editing Time (min)",
    "Pages": "Pages",
    "Words": "Words",
    "Characters": "Characters",
    "CharactersWithSpaces": "Characters (with spaces)",
    "Lines": "Lines",
    "Paragraphs": "Paragraphs",
    "Slides": "Slides",
    "Notes": "Notes",
    "HiddenSlides": "Hidden Slides",
    "PresentationFormat": "Presentation Format",
    "DocSecurity": "Document Security",
    "SharedDoc": "Shared Document",
    "HyperlinksChanged": "Hyperlinks Changed",
    "LinksUpToDate": "Links Up To Date",
    "DigSig": "Digital Signature",
}

ODF_META_LABELS = {
    "generator": "Generator",
    "title": "Title",
    "description": "Description",
    "subject": "Subject",
    "keywords": "Keywords",
    "initial-creator": "Initial Creator",
    "creator": "Last Modified By",
    "printed-by": "Printed By",
    "creation-date": "Created",
    "date": "Modified",
    "print-date": "Last Printed",
    "template": "Template",
    "editing-cycles": "Editing Cycles",
    "editing-duration": "Editing Duration",
    "language": "Language",
    "document-statistic": "Document Statistics",
    "user-defined": "User Defined",
}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _read_zip_member(
    archive: zipfile.ZipFile, name: str, limit: int = MAX_XML_SIZE
) -> bytes | None:
    try:
        info = archive.getinfo(name)
    except KeyError:
        return None
    if info.file_size > limit:
        return None
    try:
        return archive.read(name)
    except KeyError, OSError, zipfile.BadZipFile, RuntimeError:
        return None


def _xml_root(data: bytes | None) -> ET.Element | None:
    if not data:
        return None
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        return None


def _parse_properties(
    data: bytes | None, labels: dict[str, str], prefix: str
) -> list[tuple[str, str]]:
    root = _xml_root(data)
    if root is None:
        return []
    values: list[tuple[str, str]] = []
    for element in root.iter():
        local = _local(element.tag)
        if local in {"property"}:
            name = element.attrib.get("name") or "property"
            text = (element.text or "").strip()
            if text:
                values.append((f"{prefix}Custom: {name}", text))
            continue
        if list(element):
            continue
        text = (element.text or "").strip()
        if not text:
            continue
        label = labels.get(local)
        if label:
            values.append((f"{prefix}{label}", text))
    return values


def _extract_ooxml(path: Path, archive: zipfile.ZipFile, section: Section, format_id: str) -> None:
    section.add("Document Kind", format_id.upper())
    names = archive.namelist()
    names_set = set(names)

    for label, value in _parse_properties(
        _read_zip_member(archive, "docProps/core.xml"), CORE_LABELS, ""
    ):
        section.add(label, value)
    for label, value in _parse_properties(
        _read_zip_member(archive, "docProps/app.xml"), APP_LABELS, ""
    ):
        section.add(label, value)
    for label, value in _parse_properties(
        _read_zip_member(archive, "docProps/custom.xml"), {}, "Custom: "
    ):
        section.add(label, value)

    if any(name.endswith("vbaProject.bin") for name in names):
        section.critical(
            "VBA Macros", "macro project found (vbaProject.bin)", "Potentially active content"
        )
    if any(name.startswith("docProps/thumbnail.") for name in names):
        section.add("Thumbnail", "docProps thumbnail present")
    if "docProps/custom.xml" in names_set:
        section.add("Custom Properties Part", "present")
    if any(name.startswith("embeddings/") or "/embeddings/" in name for name in names):
        embedded = [
            name for name in names if name.startswith("embeddings/") or "/embeddings/" in name
        ]
        section.warn("Embedded Objects", f"{len(embedded)}: {', '.join(embedded[:15])}")

    external_targets: list[str] = []
    for name in names:
        if not name.endswith(".rels"):
            continue
        data = _read_zip_member(archive, name, 2 * 1024 * 1024)
        if not data:
            continue
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            continue
        for rel in root:
            if rel.attrib.get("TargetMode") == "External":
                target = rel.attrib.get("Target", "")
                if target and target not in external_targets:
                    external_targets.append(target)
    if external_targets:
        section.warn(
            "External Relationships",
            f"{len(external_targets)}: {', '.join(external_targets[:15])}",
            "Document references external resources or linked templates",
        )

    comments_parts = [
        name for name in names if "comments" in name.lower() and name.endswith(".xml")
    ]
    if comments_parts:
        authors: list[str] = []
        for part in comments_parts:
            data = _read_zip_member(archive, part, 4 * 1024 * 1024)
            if not data:
                continue
            try:
                root = ET.fromstring(data)
            except ET.ParseError:
                continue
            for element in root.iter():
                if _local(element.tag) == "comment":
                    author = element.attrib.get("author")
                    if author and author not in authors:
                        authors.append(author)
        detail = f"authors: {', '.join(authors[:15])}" if authors else None
        section.add("Comments Part", f"{len(comments_parts)} part(s)", "info", detail)

    if "word/people.xml" in names_set:
        data = _read_zip_member(archive, "word/people.xml", 2 * 1024 * 1024)
        root = _xml_root(data)
        if root is not None:
            people = []
            for element in root.iter():
                if _local(element.tag) == "person":
                    author = element.attrib.get("author")
                    if author:
                        people.append(author)
            if people:
                section.add("Document Contributors", ", ".join(dict.fromkeys(people)))

    if format_id in {"docx", "docm"}:
        data = _read_zip_member(archive, "word/document.xml", 8 * 1024 * 1024)
        if data:
            text = data.decode("utf-8", errors="ignore")
            insertions = len(re.findall(r"<w:ins\b", text))
            deletions = len(re.findall(r"<w:del\b", text))
            if insertions or deletions:
                section.warn(
                    "Tracked Changes",
                    f"{insertions} insertion(s), {deletions} deletion(s)",
                    "Deleted text may remain recoverable in the document XML",
                )
        headers = [name for name in names if re.match(r"word/header\d*\.xml$", name)]
        footers = [name for name in names if re.match(r"word/footer\d*\.xml$", name)]
        section.add("Headers / Footers", f"{len(headers)} header(s), {len(footers)} footer(s)")
    elif format_id in {"xlsx", "xlsm"}:
        data = _read_zip_member(archive, "xl/workbook.xml", 4 * 1024 * 1024)
        root = _xml_root(data)
        sheets: list[str] = []
        hidden: list[str] = []
        if root is not None:
            for element in root.iter():
                if _local(element.tag) == "sheet":
                    name = element.attrib.get("name", "unnamed")
                    sheets.append(name)
                    if element.attrib.get("state") in {"hidden", "veryHidden"}:
                        hidden.append(name)
        if sheets:
            section.add("Worksheets", f"{len(sheets)}: {', '.join(sheets[:30])}")
        if hidden:
            section.warn("Hidden Worksheets", ", ".join(hidden))
        external = [name for name in names if name.startswith("xl/externalLinks/")]
        if external:
            section.warn("External Workbook Links", f"{len(external)} external link part(s)")
        if any(name.startswith("xl/pivotCache/") for name in names):
            section.add("Pivot Cache", "present (may retain removed source data)")
    elif format_id in {"pptx", "pptm"}:
        slides = sorted(name for name in names if re.match(r"ppt/slides/slide\d+\.xml$", name))
        notes = sorted(
            name for name in names if re.match(r"ppt/notesSlides/notesSlide\d+\.xml$", name)
        )
        section.add("Slide Parts", len(slides))
        section.add("Notes Slides", len(notes))
        hidden = 0
        for slide in slides:
            data = _read_zip_member(archive, slide, 4 * 1024 * 1024)
            if not data:
                continue
            try:
                root = ET.fromstring(data)
            except ET.ParseError:
                continue
            if root.attrib.get("show") == "0":
                hidden += 1
        if hidden:
            section.warn("Hidden Slides", hidden)


def _extract_odf(path: Path, archive: zipfile.ZipFile, section: Section, format_id: str) -> None:
    section.add("Document Kind", format_id.upper())
    data = _read_zip_member(archive, "meta.xml")
    root = _xml_root(data)
    names = archive.namelist()
    if root is not None:
        for element in root.iter():
            local = _local(element.tag)
            if local == "document-statistic":
                stats = {_local(k): v for k, v in element.attrib.items() if v}
                if stats:
                    section.add("Document Statistics", stats)
                continue
            if local == "user-defined":
                name = next((v for k, v in element.attrib.items() if _local(k) == "name"), "custom")
                text = (element.text or "").strip()
                if text:
                    section.add(f"User Defined: {name}", text)
                continue
            label = ODF_META_LABELS.get(local)
            if not label or list(element):
                continue
            text = (element.text or "").strip()
            if text:
                section.add(label, text)
    if any(name.startswith("Thumbnails/") for name in names):
        section.add("Thumbnail", "embedded thumbnail present")
    if any(name == "Pictures" or name.startswith("Pictures/") for name in names):
        section.add("Embedded Pictures", "present")
    if any(
        "Object" in name and name.endswith("/") is False
        for name in names
        if name.startswith("Object")
    ):
        section.add("Embedded Objects", "present")


def _extract_epub(path: Path, archive: zipfile.ZipFile, section: Section) -> None:
    section.add("Document Kind", "EPUB")
    container = _read_zip_member(archive, "META-INF/container.xml")
    root = _xml_root(container)
    opf_path = None
    if root is not None:
        for element in root.iter():
            if _local(element.tag) == "rootfile":
                opf_path = element.attrib.get("full-path")
                break
    if not opf_path:
        section.add("OPF", "container.xml missing rootfile")
        return
    section.add("OPF Path", opf_path)
    data = _read_zip_member(archive, opf_path)
    root = _xml_root(data)
    if root is None:
        section.add("OPF", "could not parse package document")
        return
    metadata_seen: set[str] = set()
    for element in root.iter():
        local = _local(element.tag)
        if local in {
            "title",
            "creator",
            "contributor",
            "publisher",
            "date",
            "language",
            "identifier",
            "rights",
            "description",
            "subject",
        }:
            text = (element.text or "").strip()
            if not text:
                continue
            label = local.title()
            if local == "creator":
                label = "Author"
            elif local == "contributor":
                label = "Contributor"
            elif local == "date":
                label = "Date"
            key = f"{label}:{text}"
            if key in metadata_seen:
                continue
            metadata_seen.add(key)
            section.add(f"EPUB {label}", text)
        elif (
            local == "meta"
            and element.attrib.get("property")
            and element.attrib.get("property") != "dcterms:modified"
        ):
            section.add(f"EPUB Meta: {element.attrib['property']}", (element.text or "").strip())
    manifest_items = [e for e in root.iter() if _local(e.tag) == "item"]
    spine_items = [e for e in root.iter() if _local(e.tag) == "itemref"]
    section.add("Manifest Items", len(manifest_items))
    section.add("Spine Items", len(spine_items))
    if "META-INF/encryption.xml" in archive.namelist():
        section.warn("Encryption / DRM", "META-INF/encryption.xml present")
    if "META-INF/rights.xml" in archive.namelist():
        section.add("DRM Rights", "META-INF/rights.xml present")


def _extract_ole(path: Path, section: Section) -> None:
    section.add("Document Kind", "Legacy OLE compound document")
    if not OLEFILE_AVAILABLE:
        section.add("OLE Parser", "olefile not installed — legacy Office metadata unavailable")
        return
    try:
        with olefile.OleFileIO(str(path)) as ole:
            streams = ["/".join(entry) for entry in ole.listdir()]
            section.add("Streams", len(streams))
            if any("VBA" in stream.upper() or "MACRO" in stream.upper() for stream in streams):
                section.critical(
                    "VBA Macros", "macro-related streams present", "Potentially active content"
                )
            meta = ole.get_metadata()
            fields = {
                "title": "Title",
                "subject": "Subject",
                "author": "Author",
                "last_saved_by": "Last Modified By",
                "company": "Company",
                "manager": "Manager",
                "comments": "Comments",
                "template": "Template",
                "revision_number": "Revision",
                "creating_application": "Application",
                "create_time": "Created",
                "last_saved_time": "Modified",
                "last_printed": "Last Printed",
                "num_pages": "Pages",
                "num_words": "Words",
                "num_chars": "Characters",
                "num_slides": "Slides",
                "notes": "Notes",
                "hidden_slides": "Hidden Slides",
                "codepage": "Code Page",
                "doc_security": "Document Security",
            }
            for attr, label in fields.items():
                value = getattr(meta, attr, None)
                if value is not None and value != "" and value != b"":
                    section.add(label, str(value))
    except Exception as exc:
        section.add("OLE Parse", f"failed: {exc}")


def extract_office(path: Path, ctx: ScanContext) -> Section | None:
    family = ctx.family
    mime = (ctx.mime or "").lower()
    is_legacy = path.suffix.lower() in {".doc", ".xls", ".ppt", ".msg", ".vsd"} or mime in {
        "application/x-ole-storage",
        "application/msword",
        "application/vnd.ms-excel",
        "application/vnd.ms-powerpoint",
    }
    if family != "document" and not is_legacy:
        return None
    section = Section("Office Document Metadata", source="office")
    if is_legacy:
        _extract_ole(path, section)
        return section
    try:
        with zipfile.ZipFile(path) as archive:
            names = set(archive.namelist())
            format_id = ctx.format_id or ""
            if format_id in OOXML_FORMATS or "[Content_Types].xml" in names:
                if not format_id:
                    if any(n.startswith("word/") for n in names):
                        format_id = "docx"
                    elif any(n.startswith("xl/") for n in names):
                        format_id = "xlsx"
                    elif any(n.startswith("ppt/") for n in names):
                        format_id = "pptx"
                _extract_ooxml(path, archive, section, format_id or "ooxml")
            elif "mimetype" in names:
                try:
                    mimetype = archive.read("mimetype").decode("ascii", errors="ignore").strip()
                except Exception:
                    mimetype = ""
                if mimetype == "application/epub+zip":
                    _extract_epub(path, archive, section)
                else:
                    _extract_odf(path, archive, section, ctx.format_id or mimetype)
            else:
                section.add("Note", "Document container is not a recognised OOXML/ODF/EPUB package")
    except zipfile.BadZipFile as exc:
        section.error = str(exc)
        section.add("Error", f"Invalid document package: {exc}", "warning")
    return section


register("office", extract_office, "OOXML, OpenDocument, EPUB and legacy OLE document metadata")
