"""Compare metadata sections between two scan reports."""

from __future__ import annotations

import json
from dataclasses import dataclass

from rattlescan.models import Item, ScanReport


@dataclass(slots=True)
class DiffEntry:
    section: str
    label: str
    status: str  # added | removed | changed
    left: str = ""
    right: str = ""


def _canonical(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def diff_reports(left: ScanReport, right: ScanReport) -> list[DiffEntry]:
    diffs: list[DiffEntry] = []
    left_sections = {section.name: section for section in left.sections}
    right_sections = {section.name: section for section in right.sections}
    all_sections = sorted(set(left_sections) | set(right_sections))
    for section_name in all_sections:
        left_items = left_sections.get(section_name)
        right_items = right_sections.get(section_name)
        left_map = {item.label: item for item in left_items.items} if left_items else {}
        right_map = {item.label: item for item in right_items.items} if right_items else {}
        labels = list(dict.fromkeys([*left_map.keys(), *right_map.keys()]))
        for label in labels:
            left_item: Item | None = left_map.get(label)
            right_item: Item | None = right_map.get(label)
            if left_item is None and right_item is not None:
                diffs.append(DiffEntry(section_name, label, "added", "", right_item.display_value))
            elif left_item is not None and right_item is None:
                diffs.append(DiffEntry(section_name, label, "removed", left_item.display_value, ""))
            elif (
                left_item is not None
                and right_item is not None
                and _canonical(left_item.value) != _canonical(right_item.value)
            ):
                diffs.append(
                    DiffEntry(
                        section_name,
                        label,
                        "changed",
                        left_item.display_value,
                        right_item.display_value,
                    )
                )
    return diffs


def diff_to_dict(diffs: list[DiffEntry]) -> list[dict[str, str]]:
    return [
        {
            "section": entry.section,
            "label": entry.label,
            "status": entry.status,
            "left": entry.left,
            "right": entry.right,
        }
        for entry in diffs
    ]
