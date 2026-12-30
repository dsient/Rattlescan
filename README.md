# Rattlescan

Rattlescan is a command-line tool for inspecting, editing, stripping and securely wiping file metadata. It detects file types by content instead of trusting extensions and handles any regular file, including formats without a dedicated parser.

## Installation

Requires Python 3.14 or newer. `uv` is recommended.

```bash
# From PyPI
pip install rattlescan

# Or install as a uv tool from a checkout
uv tool install .
uv tool install ".[archives]"  # with 7-Zip and RAR listing support

# Run from a checkout without installing
uv sync
uv run rattlescan --version
```

## Quick Start

```bash
# Bare path is shorthand for `rattlescan scan PATH`
rattlescan photo.jpg

# Machine-readable scan output
rattlescan scan photo.jpg --json

# Deep analysis: strings, indicators, embedded signatures, risk evidence
rattlescan scan suspicious.bin --deep --explain --json

# Scan a directory into a summary table
rattlescan scan ~/Downloads --recursive --summary --no-color

# Strip metadata to photo.cleaned.jpg
rattlescan strip photo.jpg

# Edit EXIF, GPS and filesystem metadata
rattlescan set photo.jpg --exif Make=MyCamera --gps 37.7749,-122.4194

# Securely overwrite and delete a file
rattlescan wipe secret.txt --method dod --verify --yes

# Guided interactive menu
rattlescan interactive
```

## Commands

### scan

`rattlescan FILE` is equivalent to `rattlescan scan FILE`.

```bash
rattlescan scan PATH [PATH ...] [OPTIONS]
  -r, --recursive            Recurse into directories
      --follow-symlinks      Follow directory symlinks while recursing
      --deep                 Enable strings, indicators, embedded signatures and risk detail
      --strings [N]          Extract up to N printable strings (default 60 with flag)
      --strings-min N        Minimum string length (default 4)
      --strings-bytes N      Bytes sampled for strings (default 4 MiB)
      --indicators           Scan for URLs, emails, IPs, keys and tokens
      --explain              Include risk evidence and ByteMap segments
      --hash ALGO            Hash algorithm, repeatable (default sha256, sha1, md5, blake2b)
      --hash-bytes N         Hash only first N bytes (0 = full file)
      --entropy-blocks N     Entropy profile blocks (default 8; deep defaults to 16)
      --max-analysis-bytes N Maximum bytes for bounded text analysis
      --max-entries N        Maximum archive/container entries listed (default 200)
      --no-external-tools    Do not call ffprobe
      --no-plugins           Do not load entry-point extractors
      --json                 JSON output
      --csv                  CSV output
      --markdown, --md       Markdown output
      --summary [--full]     Compact summary (--full also prints full reports)
      --single               Treat the first path literally
      --no-color             Disable ANSI colors
  -o, --output FILE          Write formatted output to a file
```

Single-file JSON prints one report object. Multiple paths print `{"reports": [...], "errors": [...]}`. Missing or unreadable inputs produce error entries and exit code `1`.

Scan sections:

| Section | Contents |
| --- | --- |
| Filesystem Metadata | Type, permissions, ownership, links, sparse status, timestamps, xattrs, timestamp warnings |
| File Type Identification | Built-in signatures, libmagic when present, extension mismatch checks |
| Cryptographic Hashes | Streaming full or partial hashes with explicit scope |
| Entropy Analysis | ByteMap statistics, compressibility, window classes, content-defined chunks |
| Image Metadata | EXIF, GPS, orientation, PNG chunks, XMP/IPTC, SVG scripts and references |
| PDF Metadata | Info/XMP, pages, encryption, forms, JavaScript, attachments, outlines |
| Audio/Video Metadata | Mutagen tags and stream info; ffprobe details for video when available |
| Office Document Metadata | OOXML, ODF, EPUB and legacy OLE; macros, relationships, embedded objects, DRM |
| Archive Metadata | ZIP/JAR/APK/WHL, TAR, gzip, bzip2, xz, zstd, optional 7z/RAR; safety and bomb checks |
| Executable Metadata | ELF, PE, Mach-O, WASM and Java class headers, sections and hardening flags |
| SQLite Database Metadata | Pages, encoding, schema objects, freelist and journal indicators |
| Text and Structured Data | Encoding, JSON/TOML/YAML/XML/CSV parsing, HTML, Markdown |
| Strings and Indicators | Printable strings and heuristic URLs, emails, IPs and credential patterns |
| Generic Binary Analysis | Unknown formats, trailing data, validated embedded signatures |
| Risk Assessment | 0-100 correlated Evidence Graph score, verdict, confidence, top reasons |

### Risk Assessment

Every scan builds one streaming ByteMap profile and reuses it for entropy, indicators, strings, generic analysis and risk scoring.

- The ByteMap classifies segments as `text`, `encoded-text`, `compressible`, `opaque`, `zero-padding`, `binary`, `low-entropy` or `mixed`.
- Trailing data after JPEG, PNG, PDF and ZIP end markers is detected, ignoring whitespace-only padding.
- Embedded file signatures are validated against format headers to reject random matches.
- Evidence from extractors and ByteMap anomalies is scored with category caps and deduplication.
- Verdicts are `minimal`, `low`, `suspicious` and `high-risk`. Treat them as investigative leads, not proof.

```bash
rattlescan scan suspicious.bin --json
rattlescan scan suspicious.bin --explain --json
```

`--explain` adds ByteMap segment details and every evidence rule, offset, weight, confidence and source.

### strip

Removes embedded metadata using atomic writes and content-based format dispatch. By default it writes `<stem>.cleaned<suffix>`.

```bash
rattlescan strip PATH [PATH ...] [OPTIONS]
  -i, --in-place           Replace the input atomically
  -o, --output FILE        Output path (one input only)
      --output-dir DIR     Output directory
  -r, --recursive          Recurse into directories
      --no-keep-icc        Remove ICC color profiles too
      --no-keep-orientation Do not preserve EXIF orientation
      --strip-embedded     Remove trailing payloads and PDF active/embedded content
      --password PASS      Password for encrypted PDFs
      --dry-run            Report what would be cleaned
      --json               JSON output
```

| Format | Behavior |
| --- | --- |
| JPEG | Lossless segment filtering; keeps ICC and orientation by default |
| PNG | Lossless chunk filtering; removes text/time/EXIF; keeps ICC and orientation |
| WebP | Lossless RIFF chunk filtering and VP8X flag updates |
| SVG | Removes metadata elements and editor namespace attributes |
| GIF, BMP, TIFF, ICO, PSD, AVIF, HEIC | Pillow re-encode; preserves animation timing and loop where supported |
| PDF | Clears Info/XMP; `--strip-embedded` rebuilds pages only |
| Audio/Video | Mutagen tag removal plus trailing ID3v1/APEv2 truncation |
| OOXML | Clears core, app and custom properties; removes thumbnails, people parts and author metadata |
| ODF and EPUB | Clears metadata and thumbnails; preserves required EPUB fields |
| ZIP, JAR, APK, WHL | Normalizes timestamps, comments and extra fields; refuses encrypted entries |
| gzip | Decompress and recompress with cleared header metadata |
| TAR and compressed TAR | Clears owner, timestamps and pax headers; preserves compression style |

Unsupported formats, encrypted ZIP entries and legacy binary Office files report a clear failure. External relationships in OOXML, ODF and EPUB are not removed by `strip`.

### set

Edits filesystem metadata and embedded tags in one command.

```bash
rattlescan set PATH [PATH ...] [OPTIONS]
  -r, --recursive
      --mtime VALUE        @unix or ISO-8601
      --atime VALUE        @unix or ISO-8601
      --chmod OCTAL        Example: 0644
      --xattr KEY=VALUE    Set extended attribute, repeatable
      --remove-xattr KEY   Remove extended attribute
      --tag KEY=VALUE      Set embedded tag, repeatable
      --remove-tag KEY     Remove embedded tag
      --exif KEY=VALUE     Set EXIF tag, repeatable
      --remove-exif KEY    Remove EXIF tag
      --gps LAT,LON        Set decimal GPS coordinates
      --dry-run
      --json
```

```bash
rattlescan set photo.jpg --exif Make=Leica --gps 37.7749,-122.4194
rattlescan set photo.jpg --remove-exif Artist
rattlescan set doc.pdf --tag title="Quarterly Report" --tag author="Alice"
rattlescan set song.wav --tag title="Track" --remove-tag artist
rattlescan set report.docx --tag title="New Title" --tag author="Carol"
```

- Audio/Video: uses mutagen with explicit ID3/MP4 field mapping.
- PDF: supports `title`, `author`, `subject`, `keywords`, `creator`, `producer`, `creationdate`, `moddate` and `trapped`.
- OOXML: edits `docProps/core.xml` fields including title, author, subject, keywords, description, category and language.
- Images: lossless JPEG APP1 and PNG eXIf editing, with Pillow fallback for other formats.
- Symlinks are refused for `set`.

### wipe

Overwrites and deletes files with streaming passes and safety checks.

```bash
rattlescan wipe PATH [PATH ...] [OPTIONS]
      --method random|zero|dod|gutmann  (default random)
      --passes N           Pass count for random and zero methods
      --verify             Read back and verify the final pass
      --recursive          Wipe directory contents and remove empty directories
      --dry-run            Show what would be wiped
      --no-shuffle-name    Do not rename before unlink
      --force              Allow wiping cwd or its ancestors
  -y, --yes                Skip interactive confirmation
      --json
```

- `random` uses `os.urandom`; `zero` writes `0x00`; `dod` is a 3-pass 0x00, 0xFF, random sequence; `gutmann` is 35 passes.
- Writes in 1 MiB chunks, fsyncs each pass and the containing directory, and verifies when `--verify` is set.
- Refuses the filesystem root, non-regular files, directories without `--recursive`, and cwd or ancestors without `--force`.
- Unlinks symlinks without touching their targets. Hard links are reported.
- Requires `--yes` in non-interactive use.

Overwrite wiping cannot guarantee erasure on SSDs, flash, copy-on-write filesystems, snapshots, backups or journaled storage. Use full-disk encryption with key destruction or hardware secure erase when strong guarantees are needed.

### manifest and verify

```bash
rattlescan manifest PATH [PATH ...] [-r]
    --algorithm ALGO          Repeatable; default sha256, sha1, md5
    --format json|sha256sum   Default json
    --base DIR                Base directory for stored relative paths
    -o, --output FILE

rattlescan verify MANIFEST [--base DIR] [--json]
```

```bash
rattlescan manifest data --recursive --base data -o manifest.json
rattlescan verify manifest.json --json
rattlescan manifest data --recursive --base data --format sha256sum -o data/SHA256SUMS
rattlescan verify data/SHA256SUMS --base data --json
```

Verification reports `checked`, `missing`, `modified`, `mtime_changed` and `errors`.

### compare

```bash
rattlescan compare LEFT RIGHT [--deep] [--strings N] [--indicators] [--json] [--markdown] [-o FILE]
```

Shows added, removed and changed metadata fields grouped by section. Exits `1` if either scan reports an error.

### timeline

```bash
rattlescan timeline PATH [PATH ...] [--since TIME] [--until TIME] [--json] [-o FILE]
```

Collects `mtime`, `atime`, `ctime` and `btime` where available. Times accept `@unix` or ISO-8601.

### carve

```bash
rattlescan carve FILE [-o OUTPUT_DIR] [--dry-run] [--max-size BYTES] [--max-items N] [--json]
```

Carves JPEG, PNG, GIF, PDF, ZIP, gzip, ELF and SQLite signatures. Outputs are named `carved_<offset><extension>`. Bounded formats use end markers; unbounded formats carve to EOF or `--max-size`.

### doctor and extractors

```bash
rattlescan doctor [--json]
rattlescan extractors [--no-plugins] [--json]
```

`doctor` reports versions, dependencies, optional tools and wipe caveats. `extractors` lists built-in and plugin extractors.

### interactive

```bash
rattlescan interactive [PATH] [--no-color]
```

- Requires an interactive terminal.
- Covers scan, strip, edit, compare, manifest, verify, timeline, carve, wipe, doctor and extractors.
- Refuses in-place stripping of symlinks or non-regular files and confirms overwrites.
- Wipe shows a dry-run preview and requires typing `WIPE` to confirm.
- User-supplied paths are stripped of terminal control sequences before display.

## Output and Exit Codes

Scan output supports Rich tables, JSON, CSV and Markdown. Strip, set, wipe, verify, timeline, carve, compare and doctor support JSON where shown above.

Exit codes:

- `0`: success
- `1`: operation failed, verification failed, or scan input/extractor errors occurred
- `2`: invalid arguments or refused destructive action

## Extractor Plugins

Plugins use the `rattlescan.extractors` entry point group.

```toml
[project.entry-points."rattlescan.extractors"]
myformat = "my_package.extractor:extract"
```

```python
from pathlib import Path
from rattlescan.context import ScanContext
from rattlescan.models import Section


def extract(path: Path, ctx: ScanContext):
    if ctx.format_id != "myformat":
        return None
    section = Section("My Format Metadata", source="myformat")
    section.add("Field", "value")
    return section
```

A plugin may return a `Section`, an iterable of sections or mappings, a `label -> value` mapping, or `None`. Plugin errors are isolated and reported in `report.errors`. Use `--no-plugins` to disable plugins.

## Limitations and Safety

- Heuristic indicators, strings, entropy and risk scores are not proof. Verify findings with specialist tools and sandboxed analysis.
- Metadata stripping does not remove document content, macros, scripts, comments or external relationships unless documented as removed.
- Carving is linear signature scanning and does not recover fragmented files reliably.
- PDF JavaScript remains unless `--strip-embedded` rebuilds pages only.
- Encrypted PDFs need `--password` for stripping and editing. Encrypted ZIP entries are not rewritten. DRM is not bypassed.
- Timeline coverage is limited to filesystem timestamps exposed by the platform.
- External tools are optional; `--no-external-tools` disables ffprobe during scans.
- xattrs and birth time depend on OS and filesystem support.

## Development

```bash
uv sync
uv run pytest -q
uv run ruff check src tests
uv run ruff format --check src tests
uv build
uv run python benchmarks/benchmark_scan.py --size-mb 8 --repeats 3 --legacy
```

See [`REVIEW.md`](REVIEW.md) for the implementation review, architecture notes and roadmap.
