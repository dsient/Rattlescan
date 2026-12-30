"""Evidence normalization and explainable risk scoring."""

from __future__ import annotations

import base64
import binascii
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from rattlescan.analysis.profile import FileProfile, get_profile

CATEGORY_CAPS: dict[str, float] = {
    "archive": 4.5,
    "document": 4.5,
    "executable": 4.5,
    "structure": 4.5,
    "script": 4.5,
    "entropy": 3.0,
    "filesystem": 2.5,
    "indicator": 2.2,
    "exposure": 1.8,
    "filetype": 1.2,
    "hardening": 1.5,
    "other": 2.0,
}

EXECUTABLE_SIGNATURES = {"ELF executable", "WebAssembly module"}
CONTAINER_SIGNATURES = {
    "ZIP archive",
    "7-Zip archive",
    "RAR archive",
    "PDF document",
    "OLE compound document",
    "SQLite database",
    "gzip stream",
}
IMAGE_SIGNATURES = {"PNG image", "JPEG image", "GIF image"}

ZIP_LIKE_FORMATS = {
    "zip",
    "jar",
    "apk",
    "whl",
    "docx",
    "docm",
    "xlsx",
    "xlsm",
    "pptx",
    "pptm",
    "odf-text",
    "odf-spreadsheet",
    "odf-presentation",
    "odf-graphics",
    "epub",
}

SELF_SIGNATURE_BY_FORMAT = {
    "jpeg": "JPEG image",
    "png": "PNG image",
    "gif": "GIF image",
    "pdf": "PDF document",
    "zip": "ZIP archive",
    "jar": "ZIP archive",
    "apk": "ZIP archive",
    "whl": "ZIP archive",
    "docx": "ZIP archive",
    "docm": "ZIP archive",
    "xlsx": "ZIP archive",
    "xlsm": "ZIP archive",
    "pptx": "ZIP archive",
    "pptm": "ZIP archive",
    "epub": "ZIP archive",
    "gzip": "gzip stream",
    "sqlite": "SQLite database",
    "elf": "ELF executable",
    "wasm": "WebAssembly module",
    "flac": "FLAC audio",
    "ogg": "Ogg stream",
    "7z": "7-Zip archive",
    "rar": "RAR archive",
}

# (section source, item label) -> (rule_id, title, weight, confidence, severity, category)
SECTION_RULES: dict[tuple[str, str], tuple[str, str, float, float, str, str]] = {
    ("archive", "Unsafe Entry Paths"): (
        "archive.traversal",
        "Archive path traversal/absolute path",
        4.8,
        0.95,
        "critical",
        "archive",
    ),
    ("archive", "Possible ZIP Bomb"): (
        "archive.zip-bomb",
        "Possible ZIP bomb",
        3.2,
        0.85,
        "warning",
        "archive",
    ),
    ("archive", "Encrypted Entries"): (
        "archive.encrypted",
        "Encrypted archive entries",
        1.2,
        0.6,
        "warning",
        "archive",
    ),
    ("archive", "Encryption"): (
        "archive.encrypted",
        "Encrypted archive",
        1.2,
        0.6,
        "warning",
        "archive",
    ),
    ("archive", "Symlink Entries"): (
        "archive.links",
        "Archive symbolic links",
        1.6,
        0.7,
        "warning",
        "archive",
    ),
    ("archive", "Link Entries"): (
        "archive.links",
        "Archive symbolic/hard links",
        1.6,
        0.7,
        "warning",
        "archive",
    ),
    ("archive", "Special Device Entries"): (
        "archive.special-device",
        "Archive device/FIFO entries",
        2.4,
        0.8,
        "warning",
        "archive",
    ),
    ("archive", "Duplicate Entries"): (
        "archive.duplicates",
        "Duplicate archive entries",
        1.0,
        0.55,
        "warning",
        "archive",
    ),
    ("pdf", "JavaScript"): (
        "pdf.javascript",
        "PDF JavaScript actions",
        4.0,
        0.85,
        "warning",
        "document",
    ),
    ("pdf", "Embedded Files"): (
        "pdf.embedded-files",
        "PDF embedded files",
        2.8,
        0.75,
        "warning",
        "document",
    ),
    ("pdf", "Incremental Updates"): (
        "pdf.incremental-updates",
        "PDF incremental revisions",
        1.0,
        0.5,
        "warning",
        "document",
    ),
    ("pdf", "Encryption"): (
        "pdf.encrypted",
        "Encrypted PDF",
        1.0,
        0.5,
        "warning",
        "document",
    ),
    ("pdf", "Digital Signatures"): (
        "pdf.digital-signature",
        "PDF digital signature field",
        0.3,
        0.4,
        "warning",
        "document",
    ),
    ("office", "VBA Macros"): (
        "office.vba-macros",
        "Office VBA macro project",
        4.8,
        0.9,
        "critical",
        "document",
    ),
    ("office", "Embedded Objects"): (
        "office.embedded-objects",
        "Embedded document objects",
        2.2,
        0.7,
        "warning",
        "document",
    ),
    ("office", "External Relationships"): (
        "office.external-relationships",
        "External document relationships",
        1.8,
        0.65,
        "warning",
        "document",
    ),
    ("office", "Hidden Worksheets"): (
        "office.hidden-worksheets",
        "Hidden worksheets",
        1.4,
        0.6,
        "warning",
        "document",
    ),
    ("office", "External Workbook Links"): (
        "office.external-links",
        "External workbook links",
        1.6,
        0.65,
        "warning",
        "document",
    ),
    ("office", "Hidden Slides"): (
        "office.hidden-slides",
        "Hidden slides",
        0.8,
        0.5,
        "warning",
        "document",
    ),
    ("office", "Tracked Changes"): (
        "office.tracked-changes",
        "Tracked changes / recoverable edits",
        0.5,
        0.45,
        "warning",
        "exposure",
    ),
    ("office", "Encryption / DRM"): (
        "epub.drm",
        "EPUB DRM/encryption",
        0.8,
        0.5,
        "warning",
        "document",
    ),
    ("executable", "High-Entropy Sections"): (
        "exec.high-entropy-sections",
        "High-entropy executable sections",
        2.6,
        0.75,
        "warning",
        "executable",
    ),
    ("executable", "Packer Indicator"): (
        "exec.packer-indicator",
        "Packer section name",
        3.0,
        0.8,
        "warning",
        "executable",
    ),
    ("executable", "Overlay Data"): (
        "exec.overlay-data",
        "Executable overlay data",
        1.8,
        0.65,
        "warning",
        "executable",
    ),
    ("executable", "Non-Executable Stack"): (
        "exec.executable-stack",
        "Executable stack (W^X missing)",
        0.8,
        0.6,
        "warning",
        "hardening",
    ),
    ("executable", "ASLR"): (
        "exec.no-aslr",
        "ASLR not enabled",
        0.6,
        0.5,
        "warning",
        "hardening",
    ),
    ("executable", "DEP/NX"): (
        "exec.no-dep",
        "DEP/NX not enabled",
        0.6,
        0.5,
        "warning",
        "hardening",
    ),
    ("executable", "Debug Information"): (
        "exec.debug-info",
        "Debug information present",
        0.2,
        0.4,
        "warning",
        "hardening",
    ),
    ("image", "Embedded Scripts"): (
        "svg.embedded-scripts",
        "Embedded script in image/SVG",
        3.8,
        0.85,
        "warning",
        "script",
    ),
    ("image", "External References"): (
        "svg.external-references",
        "External references in SVG",
        1.4,
        0.6,
        "warning",
        "script",
    ),
    ("image", "GPS Coordinates"): (
        "image.gps-location",
        "Embedded GPS location",
        0.5,
        0.75,
        "warning",
        "exposure",
    ),
    ("image", "EXIF Thumbnail"): (
        "image.exif-thumbnail",
        "Embedded EXIF thumbnail",
        0.2,
        0.5,
        "warning",
        "exposure",
    ),
    ("filesystem", "Setuid Bit"): (
        "fs.setuid",
        "Setuid executable",
        2.0,
        0.85,
        "critical",
        "filesystem",
    ),
    ("filesystem", "Setgid Bit"): (
        "fs.setgid",
        "Setgid executable",
        1.0,
        0.65,
        "warning",
        "filesystem",
    ),
    ("filesystem", "World Writable"): (
        "fs.world-writable",
        "World-writable file",
        1.2,
        0.7,
        "warning",
        "filesystem",
    ),
    ("filetype", "Extension Mismatch"): (
        "filetype.extension-mismatch",
        "Extension does not match content",
        0.9,
        0.7,
        "warning",
        "filetype",
    ),
    ("filetype", "Missing Extension"): (
        "filetype.missing-extension",
        "Missing file extension",
        0.5,
        0.55,
        "warning",
        "filetype",
    ),
    ("text", "HTML Contains Scripts"): (
        "html.scripts",
        "HTML contains scripts",
        1.2,
        0.55,
        "warning",
        "script",
    ),
    ("text", "HTML Contains Forms"): (
        "html.forms",
        "HTML contains forms",
        0.2,
        0.4,
        "warning",
        "other",
    ),
}

SCRIPT_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"powershell", "PowerShell"),
    (b"invoke-expression", "Invoke-Expression"),
    (b"iex ", "IEX"),
    (b"frombase64string", "FromBase64String"),
    (b"webclient", "WebClient"),
    (b"downloadstring", "DownloadString"),
    (b"downloadfile", "DownloadFile"),
    (b"start-process", "Start-Process"),
    (b"mimikatz", "Mimikatz"),
    (b"mshta", "mshta"),
    (b"certutil", "certutil"),
    (b"bitsadmin", "bitsadmin"),
    (b"regsvr32", "regsvr32"),
    (b"schtasks", "schtasks"),
    (b"wscript.shell", "WScript.Shell"),
    (b"/bin/sh", "/bin/sh"),
    (b"bash -c", "bash -c"),
    (b"nc -e", "netcat exec"),
    (b"os.system(", "os.system"),
    (b"subprocess.", "subprocess"),
    (b"eval(", "eval"),
    (b"exec(", "exec"),
    (b"document.write(unescape", "JS unescape"),
    (b"atob(", "atob"),
    (b"javascript:", "javascript URI"),
)
STRONG_SCRIPT_MARKERS = {
    "PowerShell",
    "Invoke-Expression",
    "FromBase64String",
    "Mimikatz",
    "mshta",
    "certutil",
    "bitsadmin",
    "regsvr32",
    "schtasks",
    "WScript.Shell",
    "netcat exec",
    "bash -c",
}
_ENCODED_COMMAND_RE = re.compile(
    rb"(?:powershell(?:\.exe)?[^\r\n]{0,80}?-(?:e|en|enc|encodedcommand)\s+"
    rb"|frombase64string\s*\(\s*['\"]?|certutil[^\r\n]{0,80}?-decode\s+\S+\s+)"
    rb"([A-Za-z0-9+/]{20,}={0,2})",
    re.IGNORECASE,
)
_HEX_RE = re.compile(rb"^[0-9a-fA-F\s]{32,}$")
_B64_RE = re.compile(rb"^[A-Za-z0-9+/=_\-\s]{20,}$")


@dataclass(slots=True)
class Evidence:
    rule_id: str
    title: str
    detail: str
    category: str
    severity: str = "warning"
    weight: float = 1.0
    confidence: float = 0.5
    source: str = "risk"
    offset: int | None = None
    span: int | None = None

    @property
    def contribution(self) -> float:
        return max(0.0, self.weight) * max(0.0, min(1.0, self.confidence))

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["contribution"] = round(self.contribution, 3)
        return payload


@dataclass(slots=True)
class RiskAssessment:
    score: int
    level: str
    confidence: float
    evidence: list[Evidence] = field(default_factory=list)
    top_reasons: list[str] = field(default_factory=list)
    category_totals: dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "level": self.level,
            "confidence": self.confidence,
            "evidence": [item.to_dict() for item in self.evidence],
            "top_reasons": self.top_reasons,
            "category_totals": self.category_totals,
        }


def _level_for_score(score: int) -> str:
    if score >= 55:
        return "high-risk"
    if score >= 30:
        return "suspicious"
    if score >= 12:
        return "low"
    return "minimal"


def assess_evidence(evidence: list[Evidence]) -> RiskAssessment:
    """Collapse evidence into a bounded, explainable 0-100 risk score."""
    deduped: list[Evidence] = []
    seen: set[tuple[str, str, int | None, str]] = set()
    for item in evidence:
        if item.weight <= 0:
            continue
        key = (item.rule_id, item.detail, item.offset, item.category)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    deduped.sort(key=lambda item: item.contribution, reverse=True)

    raw_category: dict[str, float] = {}
    for item in deduped:
        raw_category[item.category] = raw_category.get(item.category, 0.0) + item.contribution
    points = 0.0
    category_totals: dict[str, float] = {}
    for category, value in raw_category.items():
        cap = CATEGORY_CAPS.get(category, CATEGORY_CAPS["other"])
        capped = min(cap, value)
        category_totals[category] = round(capped, 3)
        points += capped
    score = min(100, round(100 * (1 - math.exp(-points / 5.0)))) if points > 0 else 0
    level = _level_for_score(score)

    if deduped:
        weight_sum = sum(item.weight for item in deduped)
        weighted_conf = sum(item.weight * item.confidence for item in deduped) / weight_sum
        sources = {item.source for item in deduped}
        confidence = min(0.98, weighted_conf + 0.05 * max(0, min(4, len(sources)) - 1))
    else:
        confidence = 0.0
    top_reasons = [f"{item.title}: {item.detail}" for item in deduped[:5]]
    return RiskAssessment(
        score=score,
        level=level,
        confidence=round(confidence, 2),
        evidence=deduped,
        top_reasons=top_reasons,
        category_totals=category_totals,
    )


def _report_evidence(report: Any) -> list[Evidence]:
    if report is None:
        return []
    evidence: list[Evidence] = []
    for section in report.sections:
        if section.name == "Risk Assessment":
            continue
        source = section.source or ""
        if source in {"entropy", "generic", "hashes", "risk"}:
            continue
        for item in section.items:
            if item.severity not in {"warning", "critical"}:
                continue
            label = str(item.label)
            mapped = SECTION_RULES.get((source, label))
            if mapped is not None:
                rule_id, title, weight, confidence, severity, category = mapped
                evidence.append(
                    Evidence(
                        rule_id=rule_id,
                        title=title,
                        detail=f"{item.display_value}",
                        category=category,
                        severity=severity,
                        weight=weight,
                        confidence=confidence,
                        source=source,
                    )
                )
                continue
            if source == "indicators" and any(
                token in label.lower() for token in ("key", "token", "private")
            ):
                evidence.append(
                    Evidence(
                        rule_id="indicator.secret-exposure",
                        title=f"Credential-like indicator ({label})",
                        detail=str(item.display_value)[:160],
                        category="indicator",
                        severity="warning",
                        weight=1.8,
                        confidence=0.8,
                        source="indicators",
                    )
                )
                continue
            # Keep low-weight fallback evidence for unexpected warnings, but never
            # turn parser/read errors into accusations.
            lowered = label.lower()
            if any(
                token in lowered
                for token in ("error", "invalid", "unreadable", "parse", "truncated", "could not")
            ):
                continue
            if source in {"archive", "pdf", "office", "executable", "image", "filesystem", "text"}:
                evidence.append(
                    Evidence(
                        rule_id=f"{source}.warning",
                        title=f"{source} warning: {label}",
                        detail=str(item.display_value)[:160],
                        category="other",
                        severity=item.severity,
                        weight=0.8 if item.severity == "warning" else 1.8,
                        confidence=0.45,
                        source=source,
                    )
                )
    return evidence


def _filter_embedded(profile: FileProfile, format_id: str, family: str) -> list[tuple[int, str]]:
    self_label = SELF_SIGNATURE_BY_FORMAT.get(format_id)
    trailing_start = profile.size - profile.trailing[0] if profile.trailing else profile.size + 1
    result: list[tuple[int, str]] = []
    for offset, label in profile.embedded:
        if self_label is not None and label == self_label:
            continue
        if family == "image" and label in IMAGE_SIGNATURES:
            continue
        # Local ZIP headers are legitimate internal structure; only payloads in
        # the trailing region are unexpected for a ZIP-based container.
        if (
            format_id in ZIP_LIKE_FORMATS or (format_id or "").startswith("odf-")
        ) and offset < trailing_start:
            continue
        result.append((offset, label))
    return result


def _decoded_views(content: bytes) -> list[bytes]:
    """Return lowercase raw and UTF-16 interpretations of decoded bytes."""
    views = [content.lower()]
    if len(content) >= 4:
        nul_ratio = content.count(0) / len(content)
        if nul_ratio >= 0.2 or content.startswith((b"\xff\xfe", b"\xfe\xff")):
            for encoding in ("utf-16-le", "utf-16-be"):
                try:
                    text = content.decode(encoding, errors="ignore")
                except Exception:
                    continue
                if text:
                    views.append(text.encode("utf-8", errors="ignore").lower())
    return views


def _decode_sample(sample: bytes) -> tuple[bytes, str] | None:
    stripped = sample.strip()
    if len(stripped) < 16:
        return None
    if _HEX_RE.match(stripped):
        try:
            cleaned = re.sub(rb"\s+", b"", stripped)
            if len(cleaned) % 2 == 0:
                return bytes.fromhex(cleaned.decode("ascii")), "hex"
        except ValueError:
            pass
    if _B64_RE.match(stripped):
        cleaned = re.sub(rb"\s+", b"", stripped).replace(b"-", b"+").replace(b"_", b"/")
        cleaned = cleaned.rstrip(b"=")
        padding = b"=" * (-len(cleaned) % 4)
        try:
            return base64.b64decode(cleaned + padding, validate=False), "base64"
        except binascii.Error, ValueError:
            return None
    return None


def _script_evidence(profile: FileProfile, family: str) -> list[Evidence]:
    evidence: list[Evidence] = []
    prefix = profile.prefix.lower()
    if not prefix:
        return evidence
    found = [label for token, label in SCRIPT_MARKERS if token in prefix]
    strong = [label for label in found if label in STRONG_SCRIPT_MARKERS]
    encoded_fraction = profile.class_fraction("encoded-text")
    if len(found) >= 2 or (strong and family in {"text", "unknown", "binary"}):
        evidence.append(
            Evidence(
                rule_id="script.suspicious-command",
                title="Suspicious command/script markers",
                detail=(
                    f"prefix contains {len(found)} script/command marker(s): "
                    + ", ".join(found[:8])
                ),
                category="script",
                severity="warning",
                weight=1.6 if len(found) >= 2 or strong else 1.0,
                confidence=0.55 if strong else 0.45,
                source="profile",
                offset=0,
                span=min(len(profile.prefix), profile.analyzed),
            )
        )
    if encoded_fraction >= 0.15 and any(
        marker in found for marker in ("eval", "exec", "atob", "JS unescape", "FromBase64String")
    ):
        evidence.append(
            Evidence(
                rule_id="script.obfuscation",
                title="Encoded/obfuscated script pattern",
                detail=(
                    f"{encoded_fraction:.0%} of the file is base64/hex-like text alongside "
                    "decoding primitives"
                ),
                category="script",
                severity="warning",
                weight=1.6,
                confidence=0.6,
                source="profile",
            )
        )
    return evidence


def _decoded_evidence(profile: FileProfile) -> list[Evidence]:
    evidence: list[Evidence] = []
    for offset, sample in profile.encoded_samples:
        decoded = _decode_sample(sample)
        if decoded is None:
            continue
        content, encoding = decoded
        views = _decoded_views(content)
        markers = [label for token, label in SCRIPT_MARKERS if any(token in view for view in views)]
        if not markers:
            continue
        strong = [label for label in markers if label in STRONG_SCRIPT_MARKERS]
        evidence.append(
            Evidence(
                rule_id="script.encoded-payload",
                title="Encoded payload decodes to suspicious content",
                detail=(
                    f"{encoding} sample at 0x{offset:x} decodes to {len(content):,} bytes "
                    f"containing: {', '.join(markers[:8])}"
                ),
                category="script",
                severity="warning",
                weight=3.0 if strong else 2.2,
                confidence=0.8 if len(markers) >= 2 or strong else 0.6,
                source="decoder",
                offset=offset,
                span=len(sample),
            )
        )
    # Also decode inline base64 arguments such as powershell -enc <base64>.
    for match in _ENCODED_COMMAND_RE.finditer(profile.prefix):
        candidate = match.group(1)
        decoded = _decode_sample(candidate)
        if decoded is None:
            continue
        content, encoding = decoded
        views = _decoded_views(content)
        markers = [label for token, label in SCRIPT_MARKERS if any(token in view for view in views)]
        if markers:
            evidence.append(
                Evidence(
                    rule_id="script.encoded-command",
                    title="Inline encoded command argument",
                    detail=(
                        f"{encoding} argument at 0x{match.start(1):x} decodes to markers: "
                        + ", ".join(markers[:8])
                    ),
                    category="script",
                    severity="warning",
                    weight=3.2,
                    confidence=0.8,
                    source="decoder",
                    offset=match.start(1),
                    span=len(candidate),
                )
            )
    return evidence


def _profile_evidence(
    profile: FileProfile,
    ctx: Any,
    existing_rules: set[str],
) -> list[Evidence]:
    evidence: list[Evidence] = []
    if profile.error:
        return evidence
    format_id = (ctx.format_id or "").lower()
    family = ctx.family

    if profile.trailing:
        count, description = profile.trailing
        offset = max(0, profile.size - count)
        evidence.append(
            Evidence(
                rule_id="structure.trailing-data",
                title="Trailing data after logical end-of-file",
                detail=f"{count:,} {description}",
                category="structure",
                severity="warning",
                weight=2.5,
                confidence=0.85,
                source="profile",
                offset=offset,
                span=count,
            )
        )
        trailing_start = positive_offset = profile.size - count
        if any(offset >= trailing_start for offset, _ in profile.embedded):
            labels = [label for offset, label in profile.embedded if offset >= trailing_start]
            evidence.append(
                Evidence(
                    rule_id="structure.trailing-payload",
                    title="Embedded file signature in trailing data",
                    detail=f"Trailing region contains: {', '.join(dict.fromkeys(labels))}",
                    category="structure",
                    severity="warning",
                    weight=2.8,
                    confidence=0.85,
                    source="profile",
                    offset=positive_offset,
                    span=count,
                )
            )

    filtered_embedded = _filter_embedded(profile, format_id, family)
    if filtered_embedded:
        by_label: dict[str, list[int]] = {}
        for offset, label in filtered_embedded:
            by_label.setdefault(label, []).append(offset)
        for label, offsets in sorted(by_label.items()):
            sample_offsets = ", ".join(f"0x{offset:x}" for offset in offsets[:5])
            more = f" (+{len(offsets) - 5} more)" if len(offsets) > 5 else ""
            executable = label in EXECUTABLE_SIGNATURES
            evidence.append(
                Evidence(
                    rule_id=(
                        "structure.embedded-executable"
                        if executable
                        else "structure.embedded-container"
                    ),
                    title=(
                        "Embedded executable signature"
                        if executable
                        else "Embedded file/container signature"
                    ),
                    detail=f"{label} at {sample_offsets}{more}",
                    category="structure",
                    severity="critical" if executable else "warning",
                    weight=3.0 if executable else 2.1,
                    confidence=0.8 if executable else 0.7,
                    source="profile",
                    offset=offsets[0],
                    span=None,
                )
            )
        if len(by_label) >= 2:
            evidence.append(
                Evidence(
                    rule_id="structure.polyglot",
                    title="Multiple embedded file types (possible polyglot)",
                    detail="Embedded signatures: " + ", ".join(sorted(by_label)),
                    category="structure",
                    severity="warning",
                    weight=2.2,
                    confidence=0.8,
                    source="profile",
                )
            )

    classes = profile.segments_by_class()
    encoded_segments = profile.encoded_segments()
    encoded_size = classes.get("encoded-text", 0)
    opaque_segments = profile.opaque_segments()
    opaque_size = sum(segment.size for segment in opaque_segments)
    analyzed = max(1, profile.analyzed)

    if encoded_size >= 256 and encoded_size / analyzed >= 0.15:
        first = encoded_segments[0]
        evidence.append(
            Evidence(
                rule_id="entropy.encoded-text",
                title="Large encoded-text region",
                detail=(
                    f"{encoded_size:,} bytes ({encoded_size / analyzed:.0%}) look like "
                    "base64/hex text"
                ),
                category="entropy",
                severity="info",
                weight=1.4,
                confidence=0.6,
                source="profile",
                offset=first.offset,
                span=encoded_size,
            )
        )

    opaque_expected = (
        family in {"image", "archive", "audio", "video", "database"}
        or format_id in ZIP_LIKE_FORMATS
        or format_id.startswith("odf-")
    )
    if opaque_size >= 256 and not opaque_expected:
        fraction = opaque_size / analyzed
        first_opaque = opaque_segments[0]
        if family == "text":
            evidence.append(
                Evidence(
                    rule_id="entropy.opaque-in-text",
                    title="Opaque high-entropy data inside text file",
                    detail=f"{opaque_size:,} bytes ({fraction:.0%}) are opaque/high-entropy",
                    category="entropy",
                    severity="warning",
                    weight=2.6,
                    confidence=0.85,
                    source="profile",
                    offset=first_opaque.offset,
                    span=opaque_size,
                )
            )
        elif family in {"binary", "unknown"}:
            if fraction >= 0.25 or opaque_size >= 4096:
                evidence.append(
                    Evidence(
                        rule_id="entropy.opaque-content",
                        title="Opaque high-entropy content",
                        detail=(
                            f"{opaque_size:,} bytes ({fraction:.0%}) are opaque/random-like; "
                            "could be compressed, encrypted or packed data"
                        ),
                        category="entropy",
                        severity="info",
                        weight=1.2,
                        confidence=0.5,
                        source="profile",
                        offset=first_opaque.offset,
                        span=opaque_size,
                    )
                )
        elif family == "executable":
            evidence.append(
                Evidence(
                    rule_id="entropy.opaque-executable",
                    title="Opaque high-entropy regions in executable",
                    detail=f"{opaque_size:,} bytes ({fraction:.0%}) are opaque/high-entropy",
                    category="entropy",
                    severity="warning",
                    weight=1.6,
                    confidence=0.6,
                    source="profile",
                    offset=first_opaque.offset,
                    span=opaque_size,
                )
            )

    non_padding = {
        name
        for name, size in classes.items()
        if name not in {"empty", "zero-padding", "mixed"} and size > 0
    }
    if (
        opaque_size > 0
        and len(non_padding) >= 2
        and any(
            name in non_padding for name in ("text", "encoded-text", "compressible", "low-entropy")
        )
    ):
        summary = ", ".join(
            f"{name} {size / analyzed:.0%}" for name, size in sorted(classes.items())
        )
        evidence.append(
            Evidence(
                rule_id="entropy.heterogeneous",
                title="Heterogeneous byte-map classes",
                detail=f"Mixed content classes across file: {summary}",
                category="entropy",
                severity="warning",
                weight=2.0,
                confidence=0.75,
                source="profile",
            )
        )

    evidence.extend(_script_evidence(profile, family))
    evidence.extend(_decoded_evidence(profile))

    if (
        format_id == "pdf"
        and "pdf.javascript" not in existing_rules
        and (b"/javascript" in profile.prefix.lower() or b"/js" in profile.prefix.lower())
    ):
        evidence.append(
            Evidence(
                rule_id="pdf.javascript-raw",
                title="JavaScript markers in PDF stream",
                detail="Raw PDF header/prefix contains /JavaScript or /JS markers",
                category="document",
                severity="warning",
                weight=2.5,
                confidence=0.65,
                source="profile",
            )
        )
    return evidence


def collect_evidence(path: Any, ctx: Any) -> list[Evidence]:
    """Collect normalized evidence from parsed sections and the shared profile."""
    report = getattr(ctx, "report", None)
    existing = _report_evidence(report)
    existing_rules = {item.rule_id for item in existing}
    profile = get_profile(path, ctx)
    profile_items = _profile_evidence(profile, ctx, existing_rules)
    return existing + profile_items
