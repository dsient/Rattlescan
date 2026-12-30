"""SQLite database header and schema metadata."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from urllib.parse import quote

from rattlescan.context import ScanContext
from rattlescan.extractors import register
from rattlescan.models import Section

WRITE_VERSIONS = {1: "legacy rollback journal", 2: "WAL"}
TEXT_ENCODINGS = {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}
AUTO_VACUUM = {0: "none", 1: "full", 2: "incremental"}


def _sqlite_version(number: int) -> str:
    return f"{number // 1_000_000}.{(number // 1000) % 1000}.{number % 1000}"


def _header_metadata(data: bytes, section: Section) -> None:
    if len(data) < 100:
        section.add("Header", "truncated")
        return
    raw_page_size = int.from_bytes(data[16:18], "big")
    page_size = 65536 if raw_page_size == 1 else raw_page_size
    section.add("Page Size", page_size)
    section.add("Write Version", WRITE_VERSIONS.get(data[18], str(data[18])))
    section.add("Read Version", WRITE_VERSIONS.get(data[19], str(data[19])))
    if data[18] == 2 or data[19] == 2:
        section.add("Journal Mode Hint", "WAL (write-ahead log)")
    section.add("Reserved Space per Page", data[20])
    section.add("File Change Counter", int.from_bytes(data[24:28], "big"))
    section.add("Header Page Count", int.from_bytes(data[28:32], "big"))
    section.add("Freelist Trunk Page", int.from_bytes(data[32:36], "big"))
    freelist_pages = int.from_bytes(data[36:40], "big")
    section.add("Freelist Pages", freelist_pages)
    if freelist_pages:
        section.warn(
            "Freelist Pages Present",
            f"{freelist_pages} page(s) are unused but still in the file",
            "Deleted records or old data may remain recoverable",
        )
    section.add("Schema Cookie", int.from_bytes(data[40:44], "big"))
    section.add("Schema Format", int.from_bytes(data[44:48], "big"))
    section.add("Encoding", TEXT_ENCODINGS.get(int.from_bytes(data[56:60], "big"), "unknown"))
    section.add("User Version", int.from_bytes(data[60:64], "big"))
    auto_vacuum = int.from_bytes(data[64:68], "big")
    section.add("Auto-Vacuum", AUTO_VACUUM.get(auto_vacuum, str(auto_vacuum)))
    application_id = int.from_bytes(data[68:72], "big")
    if application_id:
        section.add("Application ID", f"0x{application_id:08x}")
    version_valid_for = int.from_bytes(data[92:96], "big")
    if version_valid_for != int.from_bytes(data[24:28], "big"):
        section.warn("Header Version Mismatch", "version-valid-for does not match change counter")
    section.add("SQLite Version (writer)", _sqlite_version(int.from_bytes(data[96:100], "big")))


def extract_database(path: Path, ctx: ScanContext) -> Section | None:
    if ctx.family != "database" and ctx.format_id != "sqlite":
        return None
    section = Section("SQLite Database Metadata", source="database")
    try:
        with path.open("rb") as handle:
            header = handle.read(100)
    except OSError as exc:
        section.error = str(exc)
        section.add("Error", f"Could not read database: {exc}", "critical")
        return section
    _header_metadata(header, section)

    for suffix, label in (
        ("-wal", "WAL file"),
        ("-shm", "SHM shared-memory file"),
        ("-journal", "Rollback journal"),
    ):
        sidecar = Path(str(path) + suffix)
        if sidecar.exists():
            size = sidecar.stat().st_size
            message = f"{label} present ({size:,} bytes)"
            if suffix == "-wal":
                section.warn(
                    "Sidecar WAL", message, "Uncheckpointed WAL may contain recent or deleted data"
                )
            else:
                section.add("Sidecar", message)

    uri = f"file:{quote(str(path.absolute()))}?mode=ro&immutable=1"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=2)
    except sqlite3.Error as exc:
        section.add("Schema Query", f"could not open read-only: {exc}")
        return section
    try:
        cursor = connection.cursor()
        try:
            rows = cursor.execute(
                "SELECT type, COUNT(*) FROM sqlite_master GROUP BY type ORDER BY type"
            ).fetchall()
            if rows:
                counts = ", ".join(f"{count} {kind}(s)" for kind, count in rows)
                section.add("Schema Objects", counts)
                table_names = [
                    row[0]
                    for row in cursor.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                    ).fetchall()
                ]
                if table_names:
                    section.add("Tables", ", ".join(table_names[:40]))
                    if len(table_names) > 40:
                        section.add("More Tables", f"{len(table_names) - 40} additional tables")
        except sqlite3.Error as exc:
            section.add("Schema Query", f"failed: {exc}")
        if ctx.options.deep:
            try:
                check = cursor.execute("PRAGMA quick_check(1)").fetchone()
                if check:
                    section.add("Quick Integrity Check", check[0])
            except sqlite3.Error as exc:
                section.add("Quick Integrity Check", f"failed: {exc}")
    finally:
        connection.close()
    return section


register(
    "database", extract_database, "SQLite header, schema counts, sidecar and freelist analysis"
)
