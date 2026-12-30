"""Printable string extraction (ASCII and UTF-16LE) from binary or text files."""

from __future__ import annotations

import re
from pathlib import Path

from rattlescan.analysis.profile import get_profile
from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

MAX_STRING_LENGTH = 300
MAX_CANDIDATES = 5000


def _compile_patterns(min_length: int) -> tuple[re.Pattern[bytes], re.Pattern[bytes]]:
    length = max(1, min_length)
    ascii_pattern = re.compile(rb"[\x20-\x7e]{" + str(length).encode() + rb",}")
    utf16_pattern = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(length).encode() + rb",}")
    return ascii_pattern, utf16_pattern


def extract_string_sample(data: bytes, min_length: int = 4) -> list[tuple[int, str, str]]:
    """Return ``(offset, encoding, text)`` tuples sorted by offset."""
    ascii_pattern, utf16_pattern = _compile_patterns(min_length)
    found: list[tuple[int, str, str]] = []
    for match in ascii_pattern.finditer(data):
        raw = match.group()
        found.append((match.start(), "ascii", raw.decode("ascii", errors="replace")))
        if len(found) >= MAX_CANDIDATES:
            break
    for match in utf16_pattern.finditer(data):
        raw = match.group()
        try:
            text = raw.decode("utf-16-le")
        except UnicodeDecodeError:
            continue
        found.append((match.start(), "utf-16le", text))
        if len(found) >= MAX_CANDIDATES * 2:
            break
    found.sort(key=lambda item: item[0])
    return found


def _truncate(text: str) -> str:
    if len(text) <= MAX_STRING_LENGTH:
        return text
    return text[:MAX_STRING_LENGTH] + f"... ({len(text)} chars)"


def extract_strings(path: Path, ctx: ScanContext) -> Section | None:
    limit = ctx.options.effective_strings()
    if limit <= 0:
        return None
    section = Section("Strings", source="strings")
    profile = get_profile(path, ctx)
    if profile.error:
        section.error = profile.error
        section.add("Error", f"Could not read strings: {profile.error}", "warning")
        return section
    sample = profile.prefix[: ctx.options.strings_bytes]
    if not sample:
        section.add("Strings", "none (empty file)")
        return section

    candidates = extract_string_sample(sample, ctx.options.strings_min_length)
    if not candidates:
        section.add("Strings", f"none with minimum length {ctx.options.strings_min_length}")
        return section

    shown = candidates[:limit]
    section.add(
        "Summary",
        f"{len(candidates):,} candidate strings in {len(sample):,}-byte sample; showing {len(shown)}",
    )
    if len(candidates) > limit:
        section.add("Truncated", f"{len(candidates) - limit:,} additional strings not shown")
    for offset, encoding, text in shown:
        label = f"0x{offset:08x} ({encoding})"
        section.add(label, _truncate(text))
    return section


register("strings", extract_strings, "printable ASCII and UTF-16LE strings with offsets")
