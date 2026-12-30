"""Generic binary fallback, trailing-data detection and embedded signatures."""

from __future__ import annotations

from pathlib import Path

from rattlescan.analysis.profile import get_profile
from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section


def extract_generic(path: Path, ctx: ScanContext) -> Section | None:
    family = ctx.family
    is_generic = family in {"binary", "unknown", "empty"}
    if not is_generic and not ctx.options.deep:
        return None
    if family == "text" and not ctx.options.deep:
        return None
    section = Section("Generic Binary Analysis", source="generic")
    profile = get_profile(path, ctx)
    if profile.error:
        section.error = profile.error
        section.add("Error", profile.error, "warning")
        return section

    if is_generic:
        section.add(
            "Format Handler",
            "No format-specific parser matched - generic filesystem, hash, entropy and optional "
            "string analysis still apply",
        )
        if not profile.analyzed:
            section.add("Content", "empty")
            return section
        section.add("First 64 Bytes (hex)", profile.head[:64].hex(" "))

    if profile.trailing:
        count, description = profile.trailing
        section.warn(
            "Trailing Data",
            f"{count:,} {description}",
            "Data appended after the logical end of the file can hide payloads or be an "
            "intentional polyglot",
        )

    if ctx.options.deep:
        section.add("Deep Analysis Scope", f"entire file streamed ({profile.analyzed:,} bytes)")
        if profile.embedded:
            section.warn(
                "Embedded File Signatures",
                f"{len(profile.embedded)} signature(s) found at non-zero offsets",
                "May indicate embedded files, polyglots or hidden/appended content",
            )
            for offset, label in profile.embedded:
                section.add(f"Embedded @0x{offset:08x}", label)
        else:
            section.add("Embedded File Signatures", "none matched")
    return section


register(
    "generic", extract_generic, "generic binary fallback, trailing data and embedded signatures"
)
