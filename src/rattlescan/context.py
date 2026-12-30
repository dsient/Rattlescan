"""Scan configuration and per-file context."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from rattlescan.models import Detection

DEFAULT_HASH_ALGORITHMS = ("sha256", "sha1", "md5", "blake2b")


@dataclass(slots=True)
class ScanOptions:
    hash_algorithms: tuple[str, ...] = DEFAULT_HASH_ALGORITHMS
    hash_bytes: int = 0  # 0 = full file; otherwise hash first N bytes (quick mode)
    deep: bool = False
    strings: int = 0  # number of printable strings to collect (0 = off)
    strings_min_length: int = 4
    strings_bytes: int = 4 * 1024 * 1024
    indicators: bool = False
    entropy_blocks: int = 16
    max_analysis_bytes: int = 8 * 1024 * 1024
    max_container_entries: int = 200
    use_external_tools: bool = True
    plugins: bool = True
    explain: bool = False  # include detailed risk evidence and ByteMap segments

    def effective_strings(self) -> int:
        if self.strings > 0:
            return self.strings
        return 60 if self.deep else 0

    def effective_indicators(self) -> bool:
        return self.indicators or self.deep

    def effective_blocks(self) -> int:
        if self.entropy_blocks > 1:
            return self.entropy_blocks
        return 16 if self.deep else 8


@dataclass(slots=True)
class ScanContext:
    options: ScanOptions = field(default_factory=ScanOptions)
    detection: Detection | None = None
    size: int = 0
    profile: Any | None = None
    report: Any | None = None

    @property
    def mime(self) -> str | None:
        return self.detection.mime if self.detection else None

    @property
    def family(self) -> str:
        return self.detection.family if self.detection else "unknown"

    @property
    def format_id(self) -> str | None:
        return self.detection.format_id if self.detection else None

    @property
    def is_text(self) -> bool:
        return self.family == "text"
