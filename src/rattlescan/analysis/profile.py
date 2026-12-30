"""Single-pass streaming ByteMap profile shared by extractors and risk scoring.

One sequential read computes:
- whole-file entropy/chi-square/printable/null statistics
- multi-scale local windows with zlib compressibility probes and classification
- merged entropy/classification segments (a compact structural map)
- content-defined chunks with stable content hashes
- trailing-data markers, embedded file signatures, and a bounded prefix
- bounded decoded samples from encoded-text regions

Memory use is bounded by the window/segment/chunk limits plus the configured
prefix sample, independent of total file size (apart from fixed read buffers).
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
import zlib
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

READ_SIZE = 1024 * 1024
WINDOW_SIZE = 64 * 1024
FULL_COUNT_THRESHOLD = 2 * 1024 * 1024
ATOM_SIZE = 4096
MIN_CHUNK_SIZE = 16 * 1024
MAX_CHUNK_SIZE = 128 * 1024
CHUNK_BOUNDARY_MASK = 0x07  # average ~8 atoms (~48 KiB) after min size
DEFAULT_MAX_SEGMENTS = 256
DEFAULT_MAX_CHUNKS = 4096
DEFAULT_EMBEDDED_LIMIT = 200
MIN_PREFIX_SAMPLE = 256 * 1024

EMBEDDED_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "PNG image"),
    (b"\xff\xd8\xff", "JPEG image"),
    (b"%PDF-", "PDF document"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x7fELF", "ELF executable"),
    (b"SQLite format 3\x00", "SQLite database"),
    (b"GIF89a", "GIF image"),
    (b"GIF87a", "GIF image"),
    (b"RIFF", "RIFF container"),
    (b"\x1f\x8b\x08", "gzip stream"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!\x1a\x07", "RAR archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE compound document"),
    (b"fLaC", "FLAC audio"),
    (b"OggS", "Ogg stream"),
    (b"\x00asm", "WebAssembly module"),
)

_EMBEDDED_LABELS = {signature: label for signature, label in EMBEDDED_SIGNATURES}
_EMBEDDED_PATTERN = re.compile(
    b"|".join(re.escape(signature) for signature, _ in EMBEDDED_SIGNATURES)
)

# Markers used to locate the logical end of common formats for trailing-data checks.
# PNG uses the complete empty IEND chunk prefix so random compressed bytes are far
# less likely to be mistaken for the end marker.
_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"\xff\xd9", "jpeg"),
    (b"\x00\x00\x00\x00IEND", "png"),
    (b"%%EOF", "pdf"),
    (b"PK\x05\x06", "zip"),
)
_MAX_TAIL = (
    max(max(len(sig) for sig, _ in EMBEDDED_SIGNATURES), max(len(m) for m, _ in _MARKERS)) - 1
)

_BASE64_BYTES = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
_PRINTABLE_BYTES = frozenset([*range(32, 127), 9, 10, 13])


@dataclass(slots=True)
class WindowStat:
    offset: int
    size: int
    entropy: float
    chi_square: float
    compressibility: float
    printable_ratio: float
    null_ratio: float
    base64_ratio: float
    classification: str


@dataclass(slots=True)
class Segment:
    offset: int
    size: int
    entropy: float
    chi_square: float
    compressibility: float
    printable_ratio: float
    null_ratio: float
    classification: str
    windows: int = 1

    @property
    def end(self) -> int:
        return self.offset + self.size

    def describe(self) -> str:
        return (
            f"0x{self.offset:08x}-0x{self.end:08x} {self.classification} "
            f"({self.size:,} B, entropy {self.entropy:.2f}, compressibility {self.compressibility:.2f})"
        )

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["end"] = self.end
        return payload


@dataclass(slots=True)
class ChunkInfo:
    offset: int
    size: int
    digest: str
    entropy: float = 0.0

    @property
    def end(self) -> int:
        return self.offset + self.size

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["end"] = self.end
        return payload


@dataclass(slots=True)
class FileProfile:
    path: str
    size: int = 0
    analyzed: int = 0
    histogram_sample_bytes: int = 0
    entropy: float = 0.0
    chi_square: float = 0.0
    compressibility: float = 1.0
    printable_ratio: float = 0.0
    null_ratio: float = 0.0
    window_size: int = WINDOW_SIZE
    window_entropies: list[float] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)
    chunks: list[ChunkInfo] = field(default_factory=list)
    chunk_count: int = 0
    chunks_truncated: bool = False
    prefix: bytes = b""
    head: bytes = b""
    encoded_samples: list[tuple[int, bytes]] = field(default_factory=list)
    trailing: tuple[int, str] | None = None
    embedded: list[tuple[int, str]] = field(default_factory=list)
    format_id: str | None = None
    error: str | None = None

    @property
    def full_histogram(self) -> bool:
        return self.histogram_sample_bytes == self.analyzed

    def segments_by_class(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for segment in self.segments:
            totals[segment.classification] = totals.get(segment.classification, 0) + segment.size
        return totals

    def class_fraction(self, classification: str) -> float:
        if not self.analyzed:
            return 0.0
        return self.segments_by_class().get(classification, 0) / self.analyzed

    def opaque_segments(self, threshold: float = 7.2) -> list[Segment]:
        return [
            segment
            for segment in self.segments
            if segment.classification == "opaque" and segment.entropy >= threshold
        ]

    def encoded_segments(self) -> list[Segment]:
        return [segment for segment in self.segments if segment.classification == "encoded-text"]

    def segment_at(self, offset: int) -> Segment | None:
        for segment in self.segments:
            if segment.offset <= offset < segment.end:
                return segment
        return None

    def to_dict(
        self, *, include_segments: bool = True, include_chunks: bool = False
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "path": self.path,
            "size": self.size,
            "analyzed": self.analyzed,
            "entropy": round(self.entropy, 4),
            "chi_square": round(self.chi_square, 2),
            "compressibility": round(self.compressibility, 4),
            "printable_ratio": round(self.printable_ratio, 4),
            "null_ratio": round(self.null_ratio, 4),
            "window_size": self.window_size,
            "chunk_count": self.chunk_count,
            "trailing": list(self.trailing) if self.trailing else None,
            "embedded": [[offset, label] for offset, label in self.embedded],
            "classes": self.segments_by_class(),
        }
        if include_segments:
            payload["segments"] = [segment.to_dict() for segment in self.segments]
        if include_chunks:
            payload["chunks"] = [chunk.to_dict() for chunk in self.chunks]
            payload["chunks_truncated"] = self.chunks_truncated
        return payload


def _entropy_from_counter(counter: Counter[int], total: int) -> float:
    if total <= 0:
        return 0.0
    result = 0.0
    for count in counter.values():
        probability = count / total
        result -= probability * math.log2(probability)
    return result


def _entropy_from_counts(counts: list[int], total: int) -> float:
    if total <= 0:
        return 0.0
    result = 0.0
    for count in counts:
        if count:
            probability = count / total
            result -= probability * math.log2(probability)
    return result


def _chi_square(counter: Counter[int], total: int) -> float:
    if total <= 0:
        return 0.0
    expected = total / 256.0
    # sum((c-E)^2/E) over the 256 bins simplifies to sum(c^2)/E - total.
    return sum(count * count for count in counter.values()) / expected - total


def _sample_window(window: bytes | bytearray, sample_size: int = 16 * 1024) -> bytes | bytearray:
    """Return a deterministic spread sample of a window (full when small)."""
    size = len(window)
    if size <= sample_size:
        return window
    parts = 4
    part_size = sample_size // parts
    result = bytearray()
    for index in range(parts):
        start = (size - part_size) * index // (parts - 1) if parts > 1 else 0
        result.extend(window[start : start + part_size])
    return result


def _compressibility(sample: bytes | bytearray) -> float:
    if not sample:
        return 1.0
    if len(sample) > 4096:
        probe = bytearray()
        for index in range(4):
            start = (len(sample) - 1024) * index // 3
            probe.extend(sample[start : start + 1024])
        raw = bytes(probe)
    else:
        raw = bytes(sample)
    compressed = zlib.compress(raw, 1)
    return len(compressed) / len(raw)


def _classify(
    entropy: float,
    compressibility: float,
    printable_ratio: float,
    null_ratio: float,
    base64_ratio: float,
    size: int,
) -> str:
    if size <= 0:
        return "empty"
    if null_ratio >= 0.95:
        return "zero-padding"
    if printable_ratio >= 0.92:
        if base64_ratio >= 0.90 and entropy >= 2.0 and size >= 32:
            return "encoded-text"
        if entropy <= 6.5:
            return "text"
    if compressibility <= 0.70:
        return "compressible"
    if entropy >= 7.2 and compressibility >= 0.95:
        return "opaque"
    if printable_ratio >= 0.70:
        return "text"
    if entropy < 4.0:
        return "low-entropy"
    if entropy >= 7.2:
        return "opaque"
    return "binary"


def _window_stat(
    window: bytes | bytearray, offset: int, *, full_histogram: bool
) -> tuple[WindowStat, Counter[int]]:
    if full_histogram or len(window) <= 16 * 1024:
        sample: bytes | bytearray = window
    else:
        sample = _sample_window(window)
    counter = Counter(sample)
    total = len(sample)
    entropy = _entropy_from_counter(counter, total)
    chi = _chi_square(counter, total)
    printable = sum(count for byte, count in counter.items() if byte in _PRINTABLE_BYTES) / total
    null_ratio = counter.get(0, 0) / total
    base64 = sum(count for byte, count in counter.items() if byte in _BASE64_BYTES) / total
    comp = _compressibility(sample)
    classification = _classify(entropy, comp, printable, null_ratio, base64, total)
    stat = WindowStat(
        offset=offset,
        size=len(window),
        entropy=entropy,
        chi_square=chi,
        compressibility=comp,
        printable_ratio=printable,
        null_ratio=null_ratio,
        base64_ratio=base64,
        classification=classification,
    )
    return stat, counter


def _merge_segment(segment: Segment, stat: WindowStat) -> None:
    total = segment.size + stat.size
    if total <= 0:
        return
    old_weight = segment.size / total
    new_weight = stat.size / total
    segment.entropy = round(segment.entropy * old_weight + stat.entropy * new_weight, 4)
    segment.chi_square = segment.chi_square * old_weight + stat.chi_square * new_weight
    segment.compressibility = round(
        segment.compressibility * old_weight + stat.compressibility * new_weight, 4
    )
    segment.printable_ratio = (
        segment.printable_ratio * old_weight + stat.printable_ratio * new_weight
    )
    segment.null_ratio = segment.null_ratio * old_weight + stat.null_ratio * new_weight
    segment.size = total
    if segment.classification != stat.classification:
        segment.classification = "mixed"
    segment.windows += 1


def _make_segment(stat: WindowStat) -> Segment:
    return Segment(
        offset=stat.offset,
        size=stat.size,
        entropy=round(stat.entropy, 4),
        chi_square=round(stat.chi_square, 2),
        compressibility=round(stat.compressibility, 4),
        printable_ratio=round(stat.printable_ratio, 4),
        null_ratio=round(stat.null_ratio, 4),
        classification=stat.classification,
    )


def _validate_embedded(path: Path, offset: int, label: str, size: int) -> bool:
    """Validate candidate embedded signatures to reject random-byte collisions."""
    if offset <= 0 or offset >= size:
        return False
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            head = handle.read(64)
    except OSError:
        return False
    if label == "JPEG image":
        if len(head) < 12 or head[:3] != b"\xff\xd8\xff":
            return False
        marker = head[3]
        if marker == 0xE0:  # JFIF
            return head[6:11] == b"JFIF\x00"
        if marker == 0xE1:  # EXIF or XMP
            return head[6:11] in {b"Exif\x00", b"http:"}
        if marker == 0xDB:  # quantization table
            return int.from_bytes(head[4:6], "big") in {67, 132}
        if marker in {0xC0, 0xC1, 0xC2, 0xC3}:
            length = int.from_bytes(head[4:6], "big")
            return length >= 11 and head[6] in {8, 12, 16}
        return False
    if label == "PNG image":
        return len(head) >= 16 and head[:8] == b"\x89PNG\r\n\x1a\n" and head[12:16] == b"IHDR"
    if label == "PDF document":
        return (
            len(head) >= 8
            and head[:5] == b"%PDF-"
            and 0x30 <= head[5] <= 0x39
            and head[6] == 0x2E
            and 0x30 <= head[7] <= 0x39
        )
    if label == "ELF executable":
        return (
            len(head) >= 20
            and head[:4] == b"\x7fELF"
            and head[4] in {1, 2}
            and head[5] in {1, 2}
            and head[6] == 1
        )
    if label == "gzip stream":
        if len(head) < 10 or head[:3] != b"\x1f\x8b\x08":
            return False
        flags = head[3]
        return (flags & 0xE0) == 0 and head[8] in {0, 2, 4}
    if label == "RIFF container":
        return (
            len(head) >= 12
            and head[:4] == b"RIFF"
            and head[8:12]
            in {
                b"WEBP",
                b"WAVE",
                b"AVI ",
                b"RMID",
                b"CDDA",
            }
        )
    if label == "FLAC audio":
        return (
            len(head) >= 8
            and head[:4] == b"fLaC"
            and (head[4] & 0x7F) == 0
            and int.from_bytes(head[5:8], "big") == 34
        )
    if label == "Ogg stream":
        return len(head) >= 5 and head[:4] == b"OggS" and head[4] == 0
    if label == "WebAssembly module":
        return len(head) >= 8 and head[:4] == b"\x00asm" and head[4:8] == b"\x01\x00\x00\x00"
    if label == "GIF image":
        return len(head) >= 10 and head[:6] in {b"GIF87a", b"GIF89a"} and head[6:10] != b"\x00" * 4
    if label == "ZIP archive":
        if len(head) < 30 or head[:4] != b"PK\x03\x04":
            return False
        method = int.from_bytes(head[8:10], "little")
        flags = int.from_bytes(head[6:8], "little")
        return method in {0, 8, 12, 14, 93, 95, 99} and not (flags & 0x0006)
    # Strong fixed-length signatures: SQLite, 7z, RAR, OLE.
    return True


def _has_trailing_payload(path: Path, size: int, trailing: int) -> bool:
    """Ignore harmless trailing whitespace/NUL padding after a logical end marker."""
    if trailing <= 0:
        return False
    if trailing > 4096:
        return True
    try:
        with path.open("rb") as handle:
            handle.seek(size - trailing)
            payload = handle.read(trailing)
    except OSError:
        return True
    return bool(payload.strip(b" \t\r\n\x00"))


def _trailing_description(offset: int, format_id: str | None, size: int) -> tuple[int, str] | None:
    if size <= offset:
        return None
    if format_id == "jpeg":
        trailing = size - (offset + 2)
        return (trailing, "bytes after JPEG EOI marker") if trailing > 0 else None
    if format_id == "png":
        trailing = size - (offset + 12)
        return (trailing, "bytes after PNG IEND chunk") if trailing > 0 else None
    if format_id == "pdf":
        trailing = size - (offset + 5)
        return (trailing, "bytes after PDF %%EOF marker") if trailing > 0 else None
    return None


def _detect_trailing(
    path: Path,
    size: int,
    format_id: str | None,
    markers: dict[str, int],
    head: bytes,
) -> tuple[int, str] | None:
    if size <= 0:
        return None
    fmt = format_id
    if fmt is None:
        if head.startswith(b"\xff\xd8\xff"):
            fmt = "jpeg"
        elif head.startswith(b"\x89PNG\r\n\x1a\n"):
            fmt = "png"
        elif head.startswith(b"%PDF-"):
            fmt = "pdf"
        elif head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            fmt = "zip"
    if fmt == "zip":
        eocd = markers.get("zip")
        if eocd is None:
            return None
        try:
            with path.open("rb") as handle:
                handle.seek(eocd)
                record = handle.read(22)
        except OSError:
            return None
        if len(record) != 22 or record[:4] != b"PK\x05\x06":
            return None
        comment_length = struct.unpack_from("<H", record, 20)[0]
        end = eocd + 22 + comment_length
        trailing = size - end
        if _has_trailing_payload(path, size, trailing):
            return trailing, "bytes after ZIP end-of-central-directory"
        return None
    if fmt in {"jpeg", "png", "pdf"}:
        marker_offset = markers.get(fmt)
        if marker_offset is None:
            return None
        # PNG marker matched the full length+IEND prefix, so the marker starts 4 bytes before IEND.
        if fmt == "png":
            marker_offset += 4
            trailing = size - (marker_offset + 8)
            if _has_trailing_payload(path, size, trailing):
                return trailing, "bytes after PNG IEND chunk"
            return None
        result = _trailing_description(marker_offset, fmt, size)
        if result is not None and _has_trailing_payload(path, size, result[0]):
            return result
        return None
    return None


def build_profile(
    path: Path,
    *,
    size: int | None = None,
    format_id: str | None = None,
    prefix_limit: int = MIN_PREFIX_SAMPLE,
    embedded_limit: int = DEFAULT_EMBEDDED_LIMIT,
    max_segments: int = DEFAULT_MAX_SEGMENTS,
    max_chunks: int = DEFAULT_MAX_CHUNKS,
    scan_embedded: bool = True,
) -> FileProfile:
    """Stream ``path`` once and construct a :class:`FileProfile`."""
    path = Path(path)
    profile = FileProfile(path=str(path), format_id=format_id)
    try:
        if size is None:
            size = path.stat().st_size
    except OSError as exc:
        profile.error = str(exc)
        return profile
    profile.size = size
    if size == 0:
        return profile

    full_histogram = size <= FULL_COUNT_THRESHOLD
    prefix_limit = max(0, prefix_limit)
    prefix_buf = bytearray()
    window_buf = bytearray()
    global_counts = [0] * 256
    histogram_total = 0
    analyzed = 0
    processed_windows = 0
    segments: list[Segment] = []
    window_entropies: list[float] = []
    encoded_samples: list[tuple[int, bytes]] = []
    encoded_sample_bytes = 0
    max_encoded_samples = 8
    max_encoded_sample_bytes = 16 * 1024

    # content-defined chunking state
    chunks: list[ChunkInfo] = []
    chunk_count = 0
    chunks_truncated = False
    atom_buf = bytearray()
    chunk_start = 0
    chunk_size = 0
    chunk_hasher = hashlib.blake2b(digest_size=16)
    atom_cursor = 0

    # markers / embedded signatures
    markers: dict[str, int] = {}
    embedded_found: dict[int, str] = {}
    search_tail = b""
    embedded_scan_limit = embedded_limit * 3 if embedded_limit else 0

    def finish_chunk() -> None:
        nonlocal chunk_start, chunk_size, chunk_hasher, chunk_count, chunks_truncated
        if chunk_size <= 0:
            return
        chunk_count += 1
        if len(chunks) < max_chunks:
            chunks.append(
                ChunkInfo(
                    offset=chunk_start,
                    size=chunk_size,
                    digest=chunk_hasher.hexdigest(),
                )
            )
        else:
            chunks_truncated = True
        chunk_size = 0
        chunk_hasher = hashlib.blake2b(digest_size=16)

    def feed_atom(atom: bytes | bytearray, absolute_offset: int, *, final: bool = False) -> None:
        nonlocal chunk_start, chunk_size, chunk_hasher
        if chunk_size == 0:
            chunk_start = absolute_offset
            chunk_hasher = hashlib.blake2b(digest_size=16)
        chunk_hasher.update(atom)
        chunk_size += len(atom)
        atom_digest = hashlib.blake2b(atom, digest_size=8).digest()
        boundary = int.from_bytes(atom_digest, "big") & CHUNK_BOUNDARY_MASK == 0
        if final or chunk_size >= MAX_CHUNK_SIZE or (chunk_size >= MIN_CHUNK_SIZE and boundary):
            finish_chunk()

    def process_window(window: bytearray, offset: int) -> None:
        nonlocal histogram_total, encoded_sample_bytes
        stat, counter = _window_stat(window, offset, full_histogram=full_histogram)
        for byte, count in counter.items():
            global_counts[byte] += count
        histogram_total += sum(counter.values())
        window_entropies.append(round(stat.entropy, 4))
        if (
            stat.classification == "encoded-text"
            and len(encoded_samples) < max_encoded_samples
            and encoded_sample_bytes < max_encoded_sample_bytes
        ):
            sample = bytes(window[:2048])
            encoded_samples.append((offset, sample))
            encoded_sample_bytes += len(sample)
        if segments:
            last = segments[-1]
            if (
                last.classification == stat.classification
                and abs(last.entropy - stat.entropy) <= 0.35
                and abs(last.compressibility - stat.compressibility) <= 0.12
                and len(segments) < max_segments
            ):
                _merge_segment(last, stat)
                return
            if len(segments) >= max_segments:
                _merge_segment(last, stat)
                return
        segments.append(_make_segment(stat))

    try:
        with path.open("rb") as handle:
            while True:
                data = handle.read(READ_SIZE)
                if not data:
                    break
                base = analyzed
                analyzed += len(data)
                if len(prefix_buf) < prefix_limit:
                    prefix_buf.extend(data[: prefix_limit - len(prefix_buf)])

                # Fixed-size windows for the ByteMap.
                offset = 0
                while offset < len(data):
                    need = WINDOW_SIZE - len(window_buf)
                    take = min(need, len(data) - offset)
                    window_buf.extend(data[offset : offset + take])
                    offset += take
                    if len(window_buf) == WINDOW_SIZE:
                        process_window(window_buf, processed_windows)
                        processed_windows += WINDOW_SIZE
                        window_buf.clear()

                # Marker and embedded-signature scanning with overlap handling.
                search_buf = search_tail + data
                search_base = base - len(search_tail)
                for marker, label in _MARKERS:
                    index = search_buf.rfind(marker)
                    if index >= 0:
                        absolute = search_base + index
                        if absolute >= 0:
                            previous = markers.get(label, -1)
                            if absolute > previous:
                                markers[label] = absolute
                if scan_embedded and embedded_limit:
                    for match in _EMBEDDED_PATTERN.finditer(search_buf):
                        absolute = search_base + match.start()
                        if absolute <= 0:
                            continue
                        label = _EMBEDDED_LABELS.get(match.group(0), "embedded data")
                        if absolute not in embedded_found:
                            embedded_found[absolute] = label
                            if len(embedded_found) >= embedded_scan_limit:
                                break
                search_tail = search_buf[-_MAX_TAIL:] if _MAX_TAIL > 0 else b""

                # Content-defined chunks on 4 KiB atoms.
                offset = 0
                while offset < len(data):
                    need = ATOM_SIZE - len(atom_buf)
                    take = min(need, len(data) - offset)
                    atom_buf.extend(data[offset : offset + take])
                    offset += take
                    if len(atom_buf) == ATOM_SIZE:
                        feed_atom(atom_buf, atom_cursor)
                        atom_cursor += len(atom_buf)
                        atom_buf.clear()
            if window_buf:
                process_window(window_buf, processed_windows)
            if atom_buf:
                feed_atom(atom_buf, atom_cursor, final=True)
                atom_cursor += len(atom_buf)
                atom_buf.clear()
            else:
                finish_chunk()
    except OSError as exc:
        profile.error = str(exc)
        return profile

    profile.analyzed = analyzed
    profile.histogram_sample_bytes = histogram_total
    if histogram_total:
        profile.entropy = _entropy_from_counts(global_counts, histogram_total)
        profile.chi_square = (
            sum(c * c for c in global_counts) / (histogram_total / 256.0) - histogram_total
        )
        profile.printable_ratio = sum(global_counts[b] for b in _PRINTABLE_BYTES) / histogram_total
        profile.null_ratio = global_counts[0] / histogram_total
        comp_weighted = sum(segment.compressibility * segment.size for segment in segments) / max(
            1, sum(segment.size for segment in segments)
        )
        profile.compressibility = comp_weighted
    profile.window_size = WINDOW_SIZE
    profile.window_entropies = window_entropies
    profile.segments = segments
    profile.chunks = chunks
    profile.chunk_count = chunk_count
    profile.chunks_truncated = chunks_truncated
    profile.prefix = bytes(prefix_buf)
    profile.head = profile.prefix[:64]
    profile.encoded_samples = encoded_samples
    validated_embedded: list[tuple[int, str]] = []
    if embedded_limit:
        for offset, label in sorted(embedded_found.items()):
            if _validate_embedded(path, offset, label, size):
                validated_embedded.append((offset, label))
                if len(validated_embedded) >= embedded_limit:
                    break
    profile.embedded = validated_embedded
    profile.trailing = _detect_trailing(path, size, format_id, markers, profile.head)

    # Approximate chunk entropy from overlapping fixed windows (no extra file reads).
    if chunks and window_entropies:
        for chunk in chunks:
            total = 0.0
            weight = 0
            first = chunk.offset // WINDOW_SIZE
            last = (chunk.end - 1) // WINDOW_SIZE
            for index in range(max(0, first), min(len(window_entropies), last + 1)):
                win_start = index * WINDOW_SIZE
                overlap = min(chunk.end, win_start + WINDOW_SIZE) - max(chunk.offset, win_start)
                if overlap > 0:
                    total += window_entropies[index] * overlap
                    weight += overlap
            if weight:
                chunk.entropy = round(total / weight, 4)
    return profile


def get_profile(path: Path, ctx: Any) -> FileProfile:
    """Return (and cache on ``ctx``) the shared profile for ``path``."""
    cached = getattr(ctx, "profile", None)
    if cached is not None:
        return cached
    options = getattr(ctx, "options", None)
    if options is not None and (
        options.effective_indicators() or options.effective_strings() or options.deep
    ):
        prefix_limit = max(MIN_PREFIX_SAMPLE, options.strings_bytes)
    else:
        prefix_limit = MIN_PREFIX_SAMPLE
    detection = getattr(ctx, "detection", None)
    profile = build_profile(
        path,
        size=getattr(ctx, "size", 0) or None,
        format_id=getattr(detection, "format_id", None) if detection else None,
        prefix_limit=prefix_limit,
        embedded_limit=getattr(options, "max_container_entries", DEFAULT_EMBEDDED_LIMIT)
        if options is not None
        else DEFAULT_EMBEDDED_LIMIT,
    )
    ctx.profile = profile
    return profile
