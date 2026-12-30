"""Archive metadata stripping (ZIP, gzip, TAR)."""

from __future__ import annotations

import bz2
import copy
import gzip
import lzma
import shutil
import tarfile
import zipfile
from pathlib import Path

from rattlescan.cleaners import StripOptions, StripResult
from rattlescan.utils import read_head

FIXED_ZIP_TIME = (1980, 1, 1, 0, 0, 0)


def clean_zip(src: Path, out: Path, options: StripOptions) -> StripResult:
    try:
        with zipfile.ZipFile(src) as source, zipfile.ZipFile(out, "w") as target:
            target.comment = b""
            entries = 0
            for info in source.infolist():
                if info.flag_bits & 0x1:
                    return StripResult(
                        False, "zip", f"encrypted ZIP entry not supported: {info.filename}"
                    )
                new_info = zipfile.ZipInfo(info.filename, date_time=FIXED_ZIP_TIME)
                new_info.compress_type = (
                    info.compress_type
                    if info.compress_type
                    in {
                        zipfile.ZIP_STORED,
                        zipfile.ZIP_DEFLATED,
                        zipfile.ZIP_BZIP2,
                        zipfile.ZIP_LZMA,
                    }
                    else zipfile.ZIP_DEFLATED
                )
                new_info.external_attr = info.external_attr
                new_info.create_system = info.create_system
                new_info.comment = b""
                new_info.extra = b""
                with source.open(info) as reader, target.open(new_info, "w") as writer:
                    shutil.copyfileobj(reader, writer, length=1024 * 1024)
                entries += 1
    except (OSError, zipfile.BadZipFile) as exc:
        return StripResult(False, "zip", f"ZIP cleaning failed: {exc}")
    return StripResult(
        True,
        "zip",
        f"ZIP metadata stripped ({entries} entries)",
        "ZIP rewrite with normalised timestamps",
        ["Removed archive comment, entry comments, extra fields and original entry timestamps"],
    )


def clean_gzip(src: Path, out: Path, options: StripOptions) -> StripResult:
    try:
        with (
            gzip.open(src, "rb") as reader,
            out.open("wb") as raw_out,
            gzip.GzipFile(
                filename="", mode="wb", fileobj=raw_out, mtime=0, compresslevel=9
            ) as writer,
        ):
            shutil.copyfileobj(reader, writer, length=1024 * 1024)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        return StripResult(False, "gzip", f"gzip cleaning failed: {exc}")
    return StripResult(
        True,
        "gzip",
        "gzip header metadata stripped",
        "decompress/recompress with cleared header",
        ["Removed original filename, comment and modification timestamp from gzip header"],
    )


def clean_tar(src: Path, out: Path, options: StripOptions) -> StripResult:
    # Match the output container to the *actual* compression, not the filename:
    # a compressed TAR with a plain name must stay compressed and a plain TAR
    # mislabeled .tar.gz must not silently gain a gzip wrapper.
    header = read_head(src, 6)
    if header.startswith(b"\x1f\x8b"):
        mode = "w:gz"
    elif header.startswith(b"BZh"):
        mode = "w:bz2"
    elif header.startswith(b"\xfd7zXZ\x00"):
        mode = "w:xz"
    elif header.startswith(b"\x28\xb5\x2f\xfd"):
        mode = "w:zst"
    else:
        mode = "w"
    try:
        with tarfile.open(src, "r:*") as source, tarfile.open(out, mode) as target:
            count = 0
            for member in source.getmembers():
                clean = copy.copy(member)
                clean.uid = 0
                clean.gid = 0
                clean.uname = ""
                clean.gname = ""
                clean.mtime = 0
                clean.pax_headers = {}
                if clean.issparse():
                    # Sparse streams are fragile to rewrite; fall back to underlying data.
                    clean.type = tarfile.REGTYPE
                if clean.isfile():
                    fileobj = source.extractfile(member)
                    if fileobj is None:
                        continue
                    with fileobj:
                        target.addfile(clean, fileobj)
                else:
                    target.addfile(clean)
                count += 1
    except (OSError, tarfile.TarError, lzma.LZMAError, bz2.BZ2Error, EOFError) as exc:
        return StripResult(False, "tar", f"TAR cleaning failed: {exc}")
    return StripResult(
        True,
        "tar",
        f"TAR metadata stripped ({count} entries)",
        "TAR rewrite with normalised ownership and timestamps",
        ["Cleared uid/gid/uname/gname/mtime/pax headers for all members"],
    )


def clean_compressed(src: Path, out: Path, options: StripOptions) -> StripResult:
    if tarfile.is_tarfile(src):
        return clean_tar(src, out, options)
    if read_head(src, 2) == b"\x1f\x8b":
        return clean_gzip(src, out, options)
    return StripResult(
        False,
        "archive",
        "metadata stripping is not supported for this compression format (supported: ZIP, gzip, TAR, and compressed TAR)",
    )
