"""Streaming cryptographic hash calculation."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section
from rattlescan.utils import CHUNK_SIZE

DISPLAY_NAMES = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "blake2b": "BLAKE2b",
    "blake2s": "BLAKE2s",
    "shake_128": "SHAKE-128",
    "shake_256": "SHAKE-256",
}


def _make_hasher(name: str) -> Any:
    key = name.lower().replace("-", "").replace("_", "")
    # Keep canonical names for hashlib.new.
    normalized = {
        "md5": "md5",
        "sha1": "sha1",
        "sha224": "sha224",
        "sha256": "sha256",
        "sha384": "sha384",
        "sha512": "sha512",
        "sha3224": "sha3_224",
        "sha3256": "sha3_256",
        "sha3384": "sha3_384",
        "sha3512": "sha3_512",
        "blake2b": "blake2b",
        "blake2s": "blake2s",
        "shake128": "shake_128",
        "shake256": "shake_256",
    }.get(key, name.lower())
    if normalized == "md5":
        return hashlib.md5(usedforsecurity=False)
    if normalized == "sha1":
        return hashlib.sha1(usedforsecurity=False)
    return hashlib.new(normalized)


def normalize_algorithm(name: str) -> str:
    key = name.lower().replace("-", "").replace("_", "")
    mapping = {
        "md5": "md5",
        "sha1": "sha1",
        "sha224": "sha224",
        "sha256": "sha256",
        "sha384": "sha384",
        "sha512": "sha512",
        "sha3224": "sha3_224",
        "sha3256": "sha3_256",
        "sha3384": "sha3_384",
        "sha3512": "sha3_512",
        "blake2b": "blake2b",
        "blake2s": "blake2s",
        "shake128": "shake_128",
        "shake256": "shake_256",
    }
    return mapping.get(key, name.lower())


def extract_hashes(path: Path, ctx: ScanContext) -> Section:
    section = Section("Cryptographic Hashes", source="hashes")
    algorithms: list[str] = []
    for algorithm in ctx.options.hash_algorithms:
        normalized = normalize_algorithm(algorithm)
        if normalized not in algorithms:
            algorithms.append(normalized)
    if not algorithms:
        section.add("Hashes", "disabled")
        return section

    hashers: dict[str, Any] = {}
    for algorithm in algorithms:
        try:
            hashers[algorithm] = _make_hasher(algorithm)
        except (ValueError, TypeError) as exc:
            section.warn(f"Unsupported {algorithm}", str(exc))

    limit = ctx.options.hash_bytes
    total = 0
    try:
        with path.open("rb") as handle:
            while True:
                size = CHUNK_SIZE
                if limit:
                    if total >= limit:
                        break
                    size = min(size, limit - total)
                data = handle.read(size)
                if not data:
                    break
                total += len(data)
                for hasher in hashers.values():
                    hasher.update(data)
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Could not read file for hashing: {exc}", "critical")
        return section

    if limit and total < limit:
        section.add("Hashing Scope", f"full file ({total:,} bytes)")
    elif limit:
        section.warn(
            "Hashing Scope",
            f"partial: first {total:,} bytes of {ctx.size:,} bytes",
            "Partial hashes cannot be compared to full-file hashes",
        )
    for algorithm, hasher in hashers.items():
        label = DISPLAY_NAMES.get(algorithm, algorithm.upper())
        if algorithm.startswith("shake_"):
            digest = hasher.hexdigest(32)
            label += " (32-byte)"
        else:
            digest = hasher.hexdigest()
        section.add(label, digest)
    return section


register("hashes", extract_hashes, "streaming cryptographic hashes")
