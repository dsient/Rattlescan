"""Entropy analysis backed by the shared single-pass ByteMap profile."""

from __future__ import annotations

from pathlib import Path

from rattlescan.analysis.profile import get_profile
from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section


def _block_profile(profile, blocks: int) -> list[float]:
    values = profile.window_entropies
    if not values or blocks <= 0:
        return []
    if len(values) <= blocks:
        return [round(value, 4) for value in values]
    if blocks == 1:
        return [round(values[len(values) // 2], 4)]
    picked = [values[round(index * (len(values) - 1) / (blocks - 1))] for index in range(blocks)]
    return [round(value, 4) for value in picked]


def extract_entropy(path: Path, ctx: ScanContext) -> Section:
    section = Section("Entropy Analysis", source="entropy")
    profile = get_profile(path, ctx)
    if profile.error:
        section.error = profile.error
        section.add("Error", f"Could not analyze file: {profile.error}", "critical")
        return section
    if profile.size == 0:
        section.add("Entropy", "N/A (empty file)")
        section.add("ByteMap", "0 segments: empty")
        return section

    section.add("Entropy", f"{profile.entropy:.4f} bits/byte (of 8.0000)")
    if profile.full_histogram:
        section.add("Sample Scope", f"entire file ({profile.analyzed:,} bytes)")
    else:
        section.add(
            "Sample Scope",
            f"entire file streamed ({profile.analyzed:,} bytes; histogram sampled "
            f"{profile.histogram_sample_bytes:,} bytes)",
        )
        section.add(
            "Histogram Sampling",
            "4 spread samples per 64 KiB window for histograms; windows, chunks, markers and "
            "embedded signatures cover the complete file",
        )

    if profile.entropy > 7.2:
        assessment = "High entropy — likely compressed, encrypted or already-random data"
    elif profile.entropy < 4.0:
        assessment = "Low entropy — likely plain text, structured or highly repetitive data"
    else:
        assessment = "Medium entropy — typical binary or mixed data"
    section.add("Assessment", assessment)
    section.add(
        "Compressibility",
        f"{profile.compressibility:.3f} (lower = more compressible; ~1.0 = opaque/random)",
    )

    sample_total = profile.histogram_sample_bytes or profile.analyzed
    section.add("Printable Bytes", f"{profile.printable_ratio:.1%}")
    section.add(
        "Null Bytes",
        f"{profile.null_ratio:.1%} ({round(profile.null_ratio * sample_total):,} bytes)",
    )
    section.add("Chi-Square (uniformity)", f"{profile.chi_square:,.1f}")

    classes = profile.segments_by_class()
    if classes:
        class_summary = ", ".join(
            f"{name} {size / max(1, profile.analyzed):.0%}"
            for name, size in sorted(classes.items(), key=lambda item: item[1], reverse=True)
        )
        section.add(
            "ByteMap",
            f"{len(profile.segments)} segment(s), {profile.chunk_count} content-defined chunk(s)",
        )
        section.add("ByteMap Classes", class_summary)
        section.add("ByteMap Dominant Class", max(classes, key=lambda name: classes[name]))
    else:
        section.add("ByteMap", "0 segments, 0 content-defined chunks")

    blocks = ctx.options.effective_blocks()
    profile_values = _block_profile(profile, blocks)
    if profile_values:
        section.add(
            "Block Profile Scope",
            f"{len(profile_values)} sampled {profile.window_size:,}-byte window(s) across file",
        )
        section.add("Block Entropy", profile_values)
        section.add(
            "Block Entropy Range",
            f"min {min(profile_values):.4f} / max {max(profile_values):.4f} bits/byte",
        )
        if ctx.options.deep and max(profile_values) - min(profile_values) > 2.0:
            section.warn(
                "Entropy Heterogeneity",
                f"blocks vary by {max(profile_values) - min(profile_values):.2f} bits/byte",
                "May indicate embedded/appended data, containers or partially compressed content",
            )
    return section


register("entropy", extract_entropy, "ByteMap streaming entropy, compressibility and segments")
