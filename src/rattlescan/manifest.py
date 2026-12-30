"""Forensic hash manifests and verification."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rattlescan.utils import CHUNK_SIZE, expand_paths, human_size

DEFAULT_ALGORITHMS = ("sha256", "sha1", "md5")


def _hasher(name: str):
    name = name.lower().replace("-", "")
    if name == "md5":
        return hashlib.md5(usedforsecurity=False)
    if name == "sha1":
        return hashlib.sha1(usedforsecurity=False)
    return hashlib.new(name)


def hash_file(path: Path, algorithms: Sequence[str] = DEFAULT_ALGORITHMS) -> dict[str, str]:
    hashers = {name: _hasher(name) for name in algorithms}
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            for hasher in hashers.values():
                hasher.update(chunk)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def create_manifest(
    paths: Sequence[str | Path],
    *,
    algorithms: Sequence[str] = DEFAULT_ALGORITHMS,
    recursive: bool = False,
    base_dir: Path | None = None,
) -> tuple[dict[str, Any], list[str]]:
    expanded, errors = expand_paths(paths, recursive=recursive)
    base = (base_dir or Path.cwd()).resolve()
    entries: list[dict[str, Any]] = []
    for path in expanded:
        try:
            if not path.is_file():
                errors.append(f"not a regular file (or broken symlink): {path}")
                continue
            # Hash the target of a symlink consistently with verification.
            st = path.stat()
            absolute = path.absolute()
            try:
                stored_path = os.path.relpath(absolute, base)
            except ValueError:
                stored_path = str(absolute)
            entry: dict[str, Any] = {
                "path": stored_path,
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "mtime": datetime.fromtimestamp(st.st_mtime, UTC).isoformat(),
                **hash_file(path, algorithms),
            }
            entries.append(entry)
        except OSError as exc:
            errors.append(f"{path}: {exc}")
    manifest = {
        "version": 1,
        "tool": "rattlescan",
        "created_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "base": str(base),
        "algorithms": list(algorithms),
        "entries": entries,
    }
    return manifest, errors


def manifest_to_sha256sum(manifest: dict[str, Any]) -> str:
    algorithm = (
        "sha256" if "sha256" in manifest.get("algorithms", []) else manifest["algorithms"][0]
    )
    lines = [f"{entry[algorithm]}  {entry['path']}" for entry in manifest.get("entries", [])]
    return "\n".join(lines) + ("\n" if lines else "")


def load_manifest(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        return json.loads(text)
    entries = []
    algorithms = ["sha256"]
    for line in text.splitlines():
        line = line.rstrip("\n")
        if not line.strip():
            continue
        if len(line) > 66 and line[64:66] in {"  ", " *"}:
            digest = line[:64]
            file_path = line[66:]
            entries.append({"path": file_path, "sha256": digest})
    return {
        "version": 1,
        "tool": "rattlescan",
        "base": str(path.parent.resolve()),
        "algorithms": algorithms,
        "entries": entries,
    }


@dataclass(slots=True)
class VerifyResult:
    ok: bool = True
    checked: int = 0
    missing: list[str] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)
    mtime_changed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def verify_manifest(
    manifest: dict[str, Any],
    *,
    manifest_dir: Path | None = None,
    base_override: Path | None = None,
) -> VerifyResult:
    result = VerifyResult()
    base_raw = manifest.get("base")
    if base_override is not None:
        base = base_override
    else:
        base = Path(base_raw) if base_raw else (manifest_dir or Path.cwd())
        if manifest_dir and not Path(base_raw or "").is_absolute():
            base = manifest_dir
    algorithms = manifest.get("algorithms") or ["sha256"]
    for entry in manifest.get("entries", []):
        raw_path = Path(entry["path"])
        target = raw_path if raw_path.is_absolute() else base / raw_path
        result.checked += 1
        if not target.is_file():
            result.missing.append(entry["path"])
            result.ok = False
            continue
        try:
            st = target.stat()
            if "size" in entry and st.st_size != entry["size"]:
                result.modified.append(
                    f"{entry['path']}: size {entry['size']} → {st.st_size} ({human_size(st.st_size)})"
                )
                result.ok = False
                continue
            expected_hashes = {alg: entry[alg] for alg in algorithms if alg in entry}
            if not expected_hashes:
                result.errors.append(
                    f"{entry['path']}: manifest entry has no hash for algorithm(s) {algorithms}"
                )
                result.ok = False
                continue
            actual = hash_file(target, list(expected_hashes))
            mismatches = [
                f"{alg}: {expected[:16]}… → {actual[alg][:16]}…"
                for alg, expected in expected_hashes.items()
                if actual[alg] != expected
            ]
            if mismatches:
                result.modified.append(f"{entry['path']}: " + ", ".join(mismatches))
                result.ok = False
            elif "mtime_ns" in entry and st.st_mtime_ns != entry["mtime_ns"]:
                result.mtime_changed.append(entry["path"])
        except OSError as exc:
            result.errors.append(f"{entry['path']}: {exc}")
            result.ok = False
    return result
