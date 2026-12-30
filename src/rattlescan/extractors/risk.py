"""Risk Assessment section built from correlated evidence and the ByteMap profile."""

from __future__ import annotations

from pathlib import Path

from rattlescan.analysis.profile import get_profile
from rattlescan.analysis.risk import assess_evidence, collect_evidence
from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section


def extract_risk(path: Path, ctx: ScanContext) -> Section:
    section = Section("Risk Assessment", source="risk")
    profile = get_profile(path, ctx)
    if profile.error:
        section.warn("Profile Error", profile.error, "Risk scoring limited")
        return section
    assessment = assess_evidence(collect_evidence(path, ctx))
    score_severity = (
        "critical"
        if assessment.level == "high-risk"
        else "warning"
        if assessment.level in {"suspicious", "low"}
        else "info"
    )
    section.add(
        "Risk Score",
        f"{assessment.score}/100 ({assessment.level})",
        score_severity,
    )
    section.add("Verdict", assessment.level)
    section.add("Confidence", f"{assessment.confidence:.0%}")
    section.add("Evidence Count", len(assessment.evidence))
    if assessment.top_reasons:
        section.add("Top Reasons", assessment.top_reasons)
    else:
        section.add("Top Reasons", "No significant risk signals identified")
    if assessment.category_totals:
        section.add(
            "Category Points",
            ", ".join(
                f"{name}={value:.1f}"
                for name, value in sorted(
                    assessment.category_totals.items(), key=lambda item: item[1], reverse=True
                )
            ),
        )

    classes = profile.segments_by_class()
    analyzed = max(1, profile.analyzed)
    class_summary = (
        ", ".join(
            f"{name} {size / analyzed:.0%}"
            for name, size in sorted(classes.items(), key=lambda item: item[1], reverse=True)
        )
        or "none"
    )
    section.add("ByteMap", f"{len(profile.segments)} segment(s): {class_summary}")
    avg_chunk = profile.analyzed // profile.chunk_count if profile.chunk_count else 0
    truncated = " (details capped)" if profile.chunks_truncated else ""
    section.add(
        "Content-Defined Chunks",
        f"{profile.chunk_count} chunk(s), average {avg_chunk:,} bytes{truncated}",
    )

    if ctx.options.explain:
        segment_lines = [segment.describe() for segment in profile.segments[:32]]
        if len(profile.segments) > 32:
            segment_lines.append(f"... {len(profile.segments) - 32} more segment(s)")
        if segment_lines:
            section.add("ByteMap Segments", segment_lines)
        for item in assessment.evidence[:32]:
            offset = f" @0x{item.offset:x}" if item.offset is not None else ""
            section.add(
                f"Evidence: {item.rule_id}",
                f"{item.title}{offset} — {item.detail} "
                f"(weight {item.weight:.1f}, confidence {item.confidence:.0%}, "
                f"source {item.source})",
            )
        if len(assessment.evidence) > 32:
            section.add(
                "Evidence Truncated",
                f"{len(assessment.evidence) - 32} additional evidence item(s) not shown",
            )

    section.add(
        "Method",
        "Static heuristic correlation of structure, entropy, metadata and indicator "
        "signals; scores are investigative leads, not proof. Verify in an isolated environment.",
    )
    return section


register("risk", extract_risk, "evidence correlation, ByteMap summary and risk scoring")
