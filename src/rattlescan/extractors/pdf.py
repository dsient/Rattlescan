"""PDF metadata, structure flags and embedded content inspection."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section
from rattlescan.utils import read_head

try:
    from pypdf import PdfReader
    from pypdf.errors import PdfReadError

    PYPDF_AVAILABLE = True
except ImportError:  # pragma: no cover - pypdf is a declared dependency
    PdfReader = None  # type: ignore[assignment,misc]
    PdfReadError = Exception  # type: ignore[assignment,misc]
    PYPDF_AVAILABLE = False


def _count_pattern(path: Path, needle: bytes, chunk_size: int = 1024 * 1024) -> int:
    count = 0
    overlap = len(needle) - 1
    tail = b""
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                data = tail + chunk
                count += data.count(needle)
                tail = data[-overlap:] if overlap > 0 else b""
    except OSError:
        return 0
    return count


def _extract_xmp(reader: Any, section: Section) -> None:
    xmp = None
    try:
        xmp = reader.xmp_metadata
    except Exception:
        xmp = None
    if not xmp:
        try:
            raw = reader.trailer["/Root"].get("/Metadata")
            if raw is None:
                return
            data = raw.get_data()
        except Exception:
            return
    else:
        data = b""
        try:
            data = xmp.stream.get_data() if hasattr(xmp, "stream") else b""
        except Exception:
            data = b""
        if not data:
            try:
                data = bytes(xmp._get_text()) if hasattr(xmp, "_get_text") else b""
            except Exception:
                data = b""
        for attr in (
            "dc_creator",
            "dc_title",
            "dc_description",
            "xmp_create_date",
            "xmp_modify_date",
            "xmp_creator_tool",
            "pdf_keywords",
            "pdf_producer",
        ):
            try:
                value = getattr(xmp, attr, None)
            except Exception:
                value = None
            if value:
                label = attr.replace("_", " ").title()
                if isinstance(value, list | tuple):
                    value = ", ".join(str(v) for v in value)
                section.add(f"XMP: {label}", str(value))
        section.add("XMP Metadata", "present")
        return
    text = data.decode("utf-8", errors="replace")
    section.add("XMP Metadata", f"present ({len(data):,} bytes)")
    for label, pattern in (
        ("XMP CreatorTool", r"xmp:CreatorTool[^>]*>([^<]+)<"),
        ("XMP Creator", r"dc:creator[^>]*>.*?<rdf:li[^>]*>([^<]+)<"),
        ("XMP Producer", r"pdf:Producer[^>]*>([^<]+)<"),
        ("XMP Title", r"dc:title[^>]*>.*?<rdf:li[^>]*>([^<]+)<"),
    ):
        match = re.search(pattern, text, re.DOTALL)
        if match:
            section.add(label, match.group(1).strip())


def _has_javascript(reader: Any) -> bool:
    try:
        root = reader.trailer["/Root"]
    except Exception:
        return False
    try:
        names = root.get("/Names")
        if names is not None:
            names_obj = names.get_object() if hasattr(names, "get_object") else names
            if "/JavaScript" in names_obj:
                return True
    except Exception:
        pass
    try:
        open_action = root.get("/OpenAction")
        if open_action is not None:
            action = open_action.get_object() if hasattr(open_action, "get_object") else open_action
            if action.get("/S") == "/JavaScript" or "/JS" in action:
                return True
            if "/Next" in action:
                return True
    except Exception:
        pass
    try:
        aa = root.get("/AA")
        if aa is not None and "/WC" in aa:
            return True
    except Exception:
        pass
    return False


def extract_pdf(path: Path, ctx: ScanContext) -> Section | None:
    if ctx.family != "pdf" and ctx.format_id != "pdf":
        return None
    section = Section("PDF Metadata", source="pdf")
    match = re.match(rb"%PDF-(\d\.\d)", read_head(path, 16))
    if match:
        section.add("PDF Version", match.group(1).decode("ascii", errors="replace"))
    revisions = _count_pattern(path, b"startxref")
    if revisions > 1:
        section.warn(
            "Incremental Updates",
            f"{revisions} revisions detected",
            "Earlier revisions may still contain replaced or deleted content",
        )
    else:
        section.add("Incremental Updates", revisions)

    if not PYPDF_AVAILABLE:
        section.add("Parser", "pypdf not installed - structural PDF metadata unavailable")
        return section
    try:
        reader = PdfReader(str(path), strict=False)
    except (PdfReadError, ValueError, OSError) as exc:
        section.error = str(exc)
        section.add("Error", f"PDF parse error: {exc}", "critical")
        return section

    try:
        page_count = len(reader.pages)
        section.add("Pages", page_count)
        if page_count:
            try:
                box = reader.pages[0].mediabox
                width = float(box.width)
                height = float(box.height)
                section.add(
                    "Page Size",
                    f"{width:.1f} x {height:.1f} pt ({width / 72:.2f} x {height / 72:.2f} in / "
                    f"{width * 25.4 / 72:.1f} x {height * 25.4 / 72:.1f} mm)",
                )
            except Exception:
                pass
    except Exception as exc:
        section.add("Pages", f"unavailable ({exc})")

    encrypted = bool(getattr(reader, "is_encrypted", False))
    section.add("Encrypted", "yes" if encrypted else "no")
    if encrypted:
        decrypted = False
        try:
            decrypted = bool(reader.decrypt(""))
        except Exception:
            decrypted = False
        if decrypted:
            section.add("Encryption", "encrypted with an empty user password (readable)")
        else:
            section.warn("Encryption", "password protected - metadata may be inaccessible")
            return section

    metadata = None
    try:
        metadata = reader.metadata
    except Exception as exc:
        section.add("Document Info", f"unreadable ({exc})")
    if metadata:
        for key, value in metadata.items():
            clean_key = str(key).lstrip("/")
            text = str(value)
            if len(text) > 300:
                text = text[:300] + "..."
            section.add(f"Info: {clean_key}", text)
    else:
        section.add("Document Info", "no Info dictionary metadata")

    _extract_xmp(reader, section)

    try:
        attachments = reader.attachments
        if attachments:
            names = list(attachments.keys())
            section.warn(
                "Embedded Files",
                f"{len(names)} attached file(s): {', '.join(names[:20])}",
            )
            for name in names[:20]:
                payloads = attachments[name]
                total = (
                    sum(len(p) for p in payloads) if isinstance(payloads, list) else len(payloads)
                )
                section.add(f"Attachment: {name}", f"{total:,} bytes")
    except Exception:
        pass

    if _has_javascript(reader):
        section.warn(
            "JavaScript", "PDF contains JavaScript actions", "Potentially active/malicious content"
        )

    try:
        fields = reader.get_fields()
        if fields:
            section.add("Form Fields", len(fields))
            names = list(fields.keys())[:20]
            section.add("Form Field Names", ", ".join(names))
            signature_fields = [
                name
                for name, field in fields.items()
                if str(getattr(field, "get", lambda *_: None)("/FT", "")) == "/Sig"
            ]
            if signature_fields:
                section.warn(
                    "Digital Signatures",
                    f"{len(signature_fields)} signature field(s) present",
                    "Modifying this PDF will invalidate digital signatures",
                )
    except Exception:
        pass

    try:
        annotation_count = 0
        for page in reader.pages:
            annots = page.get("/Annots")
            if annots is not None:
                annotation_count += len(
                    annots.get_object() if hasattr(annots, "get_object") else annots
                )
        if annotation_count:
            section.add("Annotations", annotation_count)
    except Exception:
        pass

    return section


register("pdf", extract_pdf, "PDF Info dictionary, XMP, attachments, forms, JS and revisions")
