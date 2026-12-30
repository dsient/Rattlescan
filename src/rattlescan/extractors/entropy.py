"""Shannon entropy analysis, byte distribution and block profiles."""

from __future__ import annotations

import math
from pathlib import Path

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section


def _counts(data: bytes) -> list[int]:
    return [data.count(value) for value in range(256)]


def _entropy(counts: list[int], total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def _profile_from_data(data: bytes, blocks: int) -> list[float]:
    if not data or blocks <= 0:
        return []
    usable = min(blocks, len(data))
    size = len(data) // usable
    if size == 0:
        return []
    values: list[float] = []
    for index in range(usable):
        chunk = data[index * size : (index + 1) * size]
        values.append(round(_entropy(_counts(chunk), len(chunk)), 4))
    return values


def _profile_across_file(
    path: Path, size: int, blocks: int, window: int = 64 * 1024
) -> list[float]:
    if size <= 0 or blocks <= 0:
        return []
    if size <= window * blocks:
        # Small file: read it all and split.
        try:
            data = path.read_bytes()
        except OSError:
            return []
        return _profile_from_data(data, blocks)
    values: list[float] = []
    span = size - window
    count = max(1, blocks)
    for index in range(count):
        offset = int(span * index / (count - 1)) if count > 1 else 0
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                chunk = handle.read(window)
        except OSError:
            break
        if chunk:
            values.append(round(_entropy(_counts(chunk), len(chunk)), 4))
    return values


def extract_entropy(path: Path, ctx: ScanContext) -> Section:
    section = Section("Entropy Analysis", source="entropy")
    try:
        size = path.stat().st_size
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Could not stat file: {exc}", "critical")
        return section
    if size == 0:
        section.add("Entropy", "N/A (empty file)")
        return section

    limit = ctx.options.max_analysis_bytes
    try:
        with path.open("rb") as handle:
            sample = handle.read(limit) if limit else handle.read()
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Could not read file: {exc}", "critical")
        return section

    counts = _counts(sample)
    total = len(sample)
    entropy = _entropy(counts, total)
    section.add("Entropy", f"{entropy:.4f} bits/byte (of 8.0000)")
    if size > total:
        section.add("Sample Scope", f"first {total:,} bytes of {size:,} bytes")
    else:
        section.add("Sample Scope", f"entire file ({total:,} bytes)")

    if entropy > 7.5:
        assessment = "High entropy — likely compressed, encrypted or already-random data"
    elif entropy < 4.0:
        assessment = "Low entropy — likely plain text, structured or highly repetitive data"
    else:
        assessment = "Medium entropy — typical binary or mixed data"
    section.add("Assessment", assessment)

    printable = sum(1 for byte in sample if 32 <= byte < 127 or byte in (9, 10, 13))
    nulls = counts[0]
    section.add("Printable Bytes", f"{printable / total:.1%}")
    section.add("Null Bytes", f"{nulls / total:.1%} ({nulls:,} bytes)")

    # Chi-square against a uniform byte distribution.
    expected = total / 256.0
    chi_square = sum((count - expected) ** 2 / expected for count in counts)
    section.add("Chi-Square (uniformity)", f"{chi_square:,.1f}")

    blocks = ctx.options.effective_blocks()
    if ctx.options.deep and size > total:
        profile = _profile_across_file(path, size, blocks)
        section.add(
            "Block Profile Scope", f"{len(profile)} evenly distributed 64 KiB windows across file"
        )
    else:
        profile = _profile_from_data(sample, blocks)
        section.add("Block Profile Scope", f"{len(profile)} equal blocks of analysed sample")
    if profile:
        section.add(
            "Block Entropy",
            profile,
        )
        section.add(
            "Block Entropy Range", f"min {min(profile):.4f} / max {max(profile):.4f} bits/byte"
        )
        if ctx.options.deep and max(profile) - min(profile) > 2.0:
            section.warn(
                "Entropy Heterogeneity",
                f"blocks vary by {max(profile) - min(profile):.2f} bits/byte",
                "May indicate embedded/appended data, containers or partially compressed content",
            )
    return section


register("entropy", extract_entropy, "Shannon entropy, byte statistics and block entropy profile")
