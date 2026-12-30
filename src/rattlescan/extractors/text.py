"""Text, source, structured data and markup metadata."""

from __future__ import annotations

import json
import re
import tomllib
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section


class _HtmlInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title = ""
        self._in_title = False
        self.meta: list[tuple[str, str]] = []
        self.scripts = 0
        self.forms = 0
        self.iframes = 0
        self.comments = 0
        self.links: list[str] = []
        self.base_href: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        mapping = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag == "meta":
            key = (
                mapping.get("name")
                or mapping.get("property")
                or mapping.get("http-equiv")
                or "meta"
            )
            content = mapping.get("content", "")
            if key != "meta" or content:
                self.meta.append((key, content))
        elif tag == "script":
            self.scripts += 1
        elif tag == "form":
            self.forms += 1
        elif tag == "iframe":
            self.iframes += 1
        elif tag == "base" and mapping.get("href"):
            self.base_href = mapping.get("href")
        elif tag in {"a", "link"} and mapping.get("href"):
            href = mapping["href"]
            if href.startswith(("http://", "https://", "//")):
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data

    def handle_comment(self, data: str) -> None:
        self.comments += 1


def _decode_text(data: bytes, detected: str | None) -> tuple[str, str]:
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace"), "UTF-8 with BOM"
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace"), "UTF-16 LE"
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace"), "UTF-16 BE"
    if detected and "utf-8" in detected.lower():
        try:
            return data.decode("utf-8"), detected
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8"), "UTF-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), (detected or "latin-1 (fallback)")


def _line_stats(data: bytes, text: str) -> dict[str, Any]:
    crlf = data.count(b"\r\n")
    lf_only = data.count(b"\n") - crlf
    cr_only = data.count(b"\r") - crlf
    lines = text.splitlines()
    non_empty = [line for line in lines if line.strip()]
    trailing_newline = bool(data) and data.endswith((b"\n", b"\r"))
    trailing_ws = sum(1 for line in lines if line and line != line.rstrip(" \t"))
    tabs = text.count("\t")
    spaces = text.count(" ")
    return {
        "Lines": len(lines) if text else 0,
        "Non-empty Lines": len(non_empty),
        "Words": len(text.split()),
        "Characters": len(text),
        "Max Line Length": max((len(line) for line in lines), default=0),
        "Average Line Length": round(len(text) / max(len(lines), 1), 1),
        "CRLF Line Endings": crlf,
        "LF-only Line Endings": lf_only,
        "CR-only Line Endings": cr_only,
        "Ends with Newline": trailing_newline,
        "Lines with Trailing Whitespace": trailing_ws,
        "Tabs": tabs,
        "Spaces": spaces,
    }


def _parse_json(text: str, section: Section) -> None:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        section.warn("JSON Validity", f"invalid: {exc.msg} at line {exc.lineno} column {exc.colno}")
        return
    section.add("JSON Validity", "valid")
    if isinstance(payload, dict):
        section.add("JSON Root", "object")
        keys = list(payload.keys())
        section.add("JSON Top-level Keys", len(keys))
        section.add(
            "JSON Keys", ", ".join(str(k) for k in keys[:30]) + (" ..." if len(keys) > 30 else "")
        )
    elif isinstance(payload, list):
        section.add("JSON Root", "array")
        section.add("JSON Array Length", len(payload))
        if payload and isinstance(payload[0], dict):
            section.add("JSON Item Keys", ", ".join(str(k) for k in list(payload[0].keys())[:20]))
    else:
        section.add("JSON Root", type(payload).__name__)


def _parse_xml(text: str, section: Section) -> None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        if "&" in text or "<!DOCTYPE" in text.upper() or "<html" in text.lower():
            section.add("XML Parse", "not well-formed XML (HTML/legacy markup)")
        else:
            section.warn("XML Parse", f"invalid: {exc}")
        return
    tag = root.tag
    if "}" in tag:
        namespace, local = tag[1:].split("}", 1)
        section.add("XML Root", local)
        section.add("XML Namespace", namespace)
    else:
        section.add("XML Root", tag)
    if root.attrib:
        section.add("XML Root Attributes", dict(list(root.attrib.items())[:20]))
    children = [child.tag.rsplit("}", 1)[-1] for child in list(root)[:30]]
    if children:
        section.add("XML Top-level Elements", ", ".join(children))
    section.add("XML Element Count", sum(1 for _ in root.iter()))


def _extract_text(path: Path, ctx: ScanContext, section: Section) -> None:
    size = path.stat().st_size
    limit = ctx.options.max_analysis_bytes
    with path.open("rb") as handle:
        data = handle.read(limit)
    if size > len(data):
        section.add("Sample Scope", f"first {len(data):,} bytes of {size:,} bytes")
    text, encoding = _decode_text(data, ctx.detection.encoding if ctx.detection else None)
    section.add("Detected Encoding", encoding)
    if data:
        section.add("UTF-8 BOM", "yes" if data.startswith(b"\xef\xbb\xbf") else "no")
    stats = _line_stats(data, text)
    for label, value in stats.items():
        section.add(label, value)

    if text.startswith("#!"):
        first_line = text.splitlines()[0][:200]
        section.add("Shebang", first_line)

    text.lstrip()
    ext = path.suffix.lower()
    mime = (ctx.mime or "").lower()
    if ext == ".json" or mime in {"application/json", "application/ld+json"}:
        if size <= limit:
            _parse_json(text, section)
        else:
            section.add("JSON Validity", "not checked (file exceeds analysis sample limit)")
    elif ext == ".jsonl" or ext == ".ndjson":
        lines = [line for line in text.splitlines() if line.strip()]
        valid = 0
        for line in lines[:1000]:
            try:
                json.loads(line)
                valid += 1
            except json.JSONDecodeError:
                break
        section.add(
            "JSON Lines", f"{valid} valid leading line(s) of {len(lines)} line(s) in sample"
        )
    elif ext in {".toml"} or mime == "application/toml":
        if size <= limit:
            try:
                payload = tomllib.loads(text)
                section.add("TOML Validity", "valid")
                section.add("TOML Tables", ", ".join(list(payload.keys())[:30]))
            except tomllib.TOMLDecodeError as exc:
                section.warn("TOML Validity", f"invalid: {exc}")
    elif ext in {".xml"} or mime in {"application/xml", "text/xml"}:
        if size <= limit:
            _parse_xml(text, section)
        else:
            section.add("XML Parse", "not checked (file exceeds analysis sample limit)")
    elif mime == "text/html" or ext in {".html", ".htm", ".xhtml"}:
        inspector = _HtmlInspector()
        try:
            inspector.feed(text)
            inspector.close()
        except Exception:
            pass
        if inspector.title.strip():
            section.add("HTML Title", inspector.title.strip()[:300])
        if inspector.base_href:
            section.add("HTML Base URL", inspector.base_href)
        for key, content in inspector.meta[:30]:
            text_value = content[:300] if len(content) > 300 else content
            section.add(f"HTML Meta: {key}", text_value or "(present)")
        section.add("HTML Scripts", inspector.scripts)
        section.add("HTML Forms", inspector.forms)
        if inspector.iframes:
            section.add("HTML Iframes", inspector.iframes)
        if inspector.comments:
            section.add("HTML Comments", inspector.comments)
        external = list(dict.fromkeys(inspector.links))
        if external:
            section.add(
                "HTML External Links", f"{len(external)} (sample: {', '.join(external[:5])})"
            )
        if inspector.scripts:
            section.warn("HTML Contains Scripts", inspector.scripts)
        if inspector.forms:
            section.warn("HTML Contains Forms", inspector.forms)
    elif ext in {".csv", ".tsv"} or mime in {"text/csv", "text/tab-separated-values"}:
        delimiter = "\t" if ext == ".tsv" else ","
        lines = [line for line in text.splitlines() if line.strip()]
        if lines:
            header = lines[0].split(delimiter)
            section.add("Delimited Columns", len(header))
            section.add("Delimited Header", ", ".join(h.strip() for h in header[:25]))
            section.add("Delimited Rows (sample)", max(len(lines) - 1, 0))

    if text.startswith("---"):
        lines = text.splitlines()
        end = next((i for i in range(1, min(len(lines), 200)) if lines[i].strip() == "---"), None)
        if end:
            keys = []
            for line in lines[1:end]:
                match = re.match(r"^([A-Za-z0-9_-]+)\s*:", line)
                if match:
                    keys.append(match.group(1))
            section.add("Front Matter", f"{end - 1} line(s)")
            if keys:
                section.add("Front Matter Keys", ", ".join(keys[:30]))


def extract_text(path: Path, ctx: ScanContext) -> Section | None:
    if ctx.family != "text":
        return None
    section = Section("Text & Structured Data", source="text")
    try:
        _extract_text(path, ctx, section)
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Could not read text file: {exc}", "warning")
    return section


register("text", extract_text, "encoding, line stats, JSON/XML/HTML/TOML/CSV metadata")
