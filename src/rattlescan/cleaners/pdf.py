"""PDF metadata stripping."""

from __future__ import annotations

import contextlib
from pathlib import Path

from rattlescan.cleaners import StripOptions, StripResult

try:
    from pypdf import PdfReader, PdfWriter

    PYPDF_AVAILABLE = True
except ImportError:  # pragma: no cover
    PdfWriter = PdfReader = None  # type: ignore[assignment,misc]
    PYPDF_AVAILABLE = False


def clean_pdf(src: Path, out: Path, options: StripOptions) -> StripResult:
    if not PYPDF_AVAILABLE:
        return StripResult(False, "pdf", "pypdf is not installed")
    try:
        reader = PdfReader(str(src))
    except Exception as exc:
        return StripResult(False, "pdf", f"PDF parse error: {exc}")
    if reader.is_encrypted:
        password = options.password or ""
        try:
            decrypted = bool(reader.decrypt(password))
        except Exception:
            decrypted = False
        if not decrypted:
            return StripResult(
                False,
                "pdf",
                "PDF is password protected; provide --password to clean it",
            )

    details: list[str] = []
    if options.strip_embedded:
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        details.append(
            "Rebuilt document from pages only (attachments, outlines, forms and scripts dropped)"
        )
    else:
        try:
            writer = PdfWriter(clone_from=reader)
        except Exception as exc:
            return StripResult(False, "pdf", f"PDF copy failed: {exc}")
        with contextlib.suppress(Exception):
            writer.metadata = None
        with contextlib.suppress(Exception):
            writer.xmp_metadata = None
        with contextlib.suppress(Exception):
            root = writer.root_object
            if "/Metadata" in root:
                del root["/Metadata"]
        # Clear trailer /Info if it survived cloning.
        with contextlib.suppress(Exception):
            trailer = writer._root_object.trailer  # type: ignore[attr-defined]
            if "/Info" in trailer:
                del trailer["/Info"]
        details.append("Document Info dictionary and XMP metadata cleared; pages/outlines retained")

    try:
        with out.open("wb") as handle:
            writer.write(handle)
    except Exception as exc:
        return StripResult(False, "pdf", f"PDF write failed: {exc}")
    return StripResult(True, "pdf", "PDF metadata stripped", "pypdf rewrite", details)
