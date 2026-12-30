"""Core data structures shared by extractors, cleaners and output renderers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SEVERITIES = ("info", "warning", "critical")


def jsonable(value: Any) -> Any:
    """Recursively convert a value into something JSON can serialize."""
    if value is None or isinstance(value, str | int | float | bool):
        return value
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, bytes | bytearray | memoryview):
        data = bytes(value)
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return f"<{len(data)} bytes: {data[:32].hex()}>"
    if isinstance(value, dict):
        return {str(k): jsonable(v) for k, v in value.items()}
    if isinstance(value, list | tuple | set | frozenset):
        return [jsonable(v) for v in value]
    return str(value)


@dataclass(slots=True)
class Item:
    """A single label/value metadata observation."""

    label: str
    value: Any
    severity: str = "info"
    detail: str | None = None

    def __post_init__(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"unknown severity: {self.severity!r}")

    @property
    def display_value(self) -> str:
        if isinstance(self.value, dict):
            return ", ".join(f"{k}={v}" for k, v in self.value.items())
        if isinstance(self.value, list | tuple):
            return ", ".join(str(v) for v in self.value)
        if isinstance(self.value, bool):
            return "yes" if self.value else "no"
        if self.value is None:
            return "n/a"
        return str(self.value).replace("\r\n", "\n").replace("\n", " ")

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"label": self.label, "value": jsonable(self.value)}
        if self.severity != "info":
            out["severity"] = self.severity
        if self.detail:
            out["detail"] = self.detail
        return out


@dataclass(slots=True)
class Section:
    """A named group of metadata items produced by one extractor."""

    name: str
    items: list[Item] = field(default_factory=list)
    source: str = "core"
    error: str | None = None

    def add(
        self,
        label: str,
        value: Any,
        severity: str = "info",
        detail: str | None = None,
    ) -> Section:
        self.items.append(Item(label, value, severity, detail))
        return self

    def warn(self, label: str, value: Any, detail: str | None = None) -> Section:
        return self.add(label, value, "warning", detail)

    def critical(self, label: str, value: Any, detail: str | None = None) -> Section:
        return self.add(label, value, "critical", detail)

    def extend(self, items: list[Item]) -> Section:
        self.items.extend(items)
        return self

    def find(self, label: str) -> Item | None:
        return next((item for item in self.items if item.label == label), None)

    @property
    def warnings(self) -> list[Item]:
        return [item for item in self.items if item.severity in ("warning", "critical")]

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "name": self.name,
            "source": self.source,
            "items": [item.to_dict() for item in self.items],
        }
        if self.error:
            out["error"] = self.error
        return out


@dataclass(slots=True)
class Detection:
    """Content-based file type detection shared across extractors."""

    mime: str | None = None
    description: str | None = None
    encoding: str | None = None
    family: str = "unknown"
    format_id: str | None = None
    source: str = ""
    extension_matches: bool | None = None
    expected_extensions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "mime": self.mime,
            "description": self.description,
            "encoding": self.encoding,
            "family": self.family,
            "format_id": self.format_id,
            "source": self.source,
            "extension_matches": self.extension_matches,
        }


@dataclass(slots=True)
class ScanReport:
    """Complete scan result for one filesystem object."""

    path: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds")
    )
    sections: list[Section] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    size: int | None = None

    def add(self, section: Section) -> Section:
        # Replace an existing section with the same name (keeps output tidy).
        for index, existing in enumerate(self.sections):
            if existing.name == section.name:
                self.sections[index] = section
                return section
        self.sections.append(section)
        return section

    def get_section(self, name: str) -> Section | None:
        return next((section for section in self.sections if section.name == name), None)

    @property
    def warnings(self) -> list[tuple[str, Item]]:
        return [(section.name, item) for section in self.sections for item in section.warnings]

    @property
    def items(self) -> list[tuple[str, Item]]:
        return [(section.name, item) for section in self.sections for item in section.items]

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "rattlescan",
            "generated_at": self.generated_at,
            "path": self.path,
            "size": self.size,
            "sections": [section.to_dict() for section in self.sections],
            "errors": list(self.errors),
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False, default=str)
