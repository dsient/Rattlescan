"""Heuristic extraction of useful indicator patterns (URLs, emails, tokens)."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path

from rattlescan.analysis.profile import get_profile
from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

MAX_PER_TYPE = 40

_PATTERNS: tuple[tuple[str, re.Pattern[bytes], str], ...] = (
    ("URL", re.compile(rb"https?://[^\s\"'<>\\\x00-\x1f]{4,2048}"), "info"),
    ("Email", re.compile(rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}"), "info"),
    ("IPv4", re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"), "info"),
    ("Private key marker", re.compile(rb"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----"), "warning"),
    (
        "JWT token",
        re.compile(rb"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
        "warning",
    ),
    ("AWS access key pattern", re.compile(rb"AKIA[0-9A-Z]{16}"), "warning"),
    ("GitHub token pattern", re.compile(rb"gh[pousr]_[A-Za-z0-9]{36,255}"), "warning"),
    ("OpenAI-style key pattern", re.compile(rb"sk-[A-Za-z0-9_-]{20,}"), "warning"),
    ("Slack token pattern", re.compile(rb"xox[baprs]-[A-Za-z0-9-]{10,}"), "warning"),
)


def extract_indicators(path: Path, ctx: ScanContext) -> Section | None:
    if not ctx.options.effective_indicators():
        return None
    section = Section("Indicators", source="indicators")
    profile = get_profile(path, ctx)
    if profile.error:
        section.error = profile.error
        section.add("Error", f"Could not scan indicators: {profile.error}", "warning")
        return section
    sample = profile.prefix[: ctx.options.strings_bytes]

    total_found = 0
    for label, pattern, severity in _PATTERNS:
        seen: list[str] = []
        seen_set: set[str] = set()
        for match in pattern.finditer(sample):
            raw = match.group()
            text = raw.decode("ascii", errors="replace")
            if label == "IPv4":
                try:
                    address = ipaddress.IPv4Address(text)
                except ValueError:
                    continue
                if address.is_loopback or address.is_unspecified:
                    continue
            if label == "Email":
                lowered = text.lower()
                if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg")) or text[:1] == "@":
                    continue
            if text in seen_set:
                continue
            seen_set.add(text)
            seen.append(text)
            if len(seen) >= MAX_PER_TYPE:
                break
        if not seen:
            continue
        total_found += len(seen)
        for text in seen:
            section.add(label, text, severity)
        if len(seen) == MAX_PER_TYPE:
            section.add(f"{label} limit", f"capped at {MAX_PER_TYPE} unique matches")

    if total_found == 0:
        section.add("Indicators", "No common indicator patterns matched in sampled content")
    else:
        section.add(
            "Method",
            f"Regex scan of first {len(sample):,} bytes — pattern matches only, verify before relying on them",
        )
    return section


register("indicators", extract_indicators, "URLs, emails, IPs and credential-like token patterns")
