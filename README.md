# Rattlescan

**Universal metadata scanner, forensic analyzer, metadata editor, sanitizer and secure wiper for the command line.**

Rattlescan 2.2 is a ground-up rewrite for **Python 3.14** and **uv**, with a **Click + rich-click + Rich** command line, a hardened interactive menu shell, and a single-pass **ByteMap + Evidence Graph** risk engine for entropy, structure and malicious-content triage. It inspects files by content rather than trusting extensions, extracts format-specific and generic metadata from any file type, strips or edits embedded metadata atomically, analyzes files for hidden/interesting data, creates and verifies cryptographic manifests, builds filesystem timelines, carves embedded objects, and securely overwrites files. Every subcommand has structured JSON output for automation, while `rattlescan interactive` offers a guided menu for humans.

> **What counts as "any file type"?** Every regular file gets filesystem metadata, content-based type detection, hashes, entropy and (optionally) strings/indicators/generic embedded-signature analysis. Recognized formats additionally get dedicated extractors (images, PDF, audio/video, Office/ODF/EPUB, archives, executables, SQLite, structured text). Unknown formats still get the full generic path instead of being skipped.

---

## Requirements and installation

- **Python 3.14+**
- **uv** (recommended; used for building, locking and running)

```bash
# Clone the repository and install runtime + dev environment
uv sync

# Run the CLI without installing globally
uv run rattlescan --version
uv run rattlescan /path/to/file

# Optional: install archive extras (7-Zip / RAR listing)
uv sync --extra archives
```

Install as a tool from a checkout or git URL:

```bash
uv tool install .
# or
uv tool install "git+https://github.com/dsient/rattlescan"
# with optional archive listing extras:
uv tool install ".[archives]"
```

Build distribution artifacts with the `uv_build` backend:

```bash
uv build
# -> dist/rattlescan-2.2.0-py3-none-any.whl
# -> dist/rattlescan-2.2.0.tar.gz
```

### Releasing (GitHub Actions → PyPI)

`.github/workflows/python-publish.yml` runs on version tag pushes (`v*`) and manual `workflow_dispatch`:

1. Verifies the tag matches `rattlescan.__version__` (`v2.2.0` ↔ `2.2.0`).
2. Runs lint/format checks, the full test suite with coverage, and `uv build`.
3. Creates (or updates) the GitHub Release with the wheel/sdist attached when triggered by a tag.
4. Publishes the distributions to PyPI using PyPI Trusted Publishing (OIDC, environment `pypi`; no stored API token).

Release a new version by bumping the version in `pyproject.toml` and `src/rattlescan/__init__.py`, updating `uv.lock`, then:

```bash
git tag v2.2.0
git push origin main v2.2.0
```

`pip install rattlescan` also works on a Python 3.14+ interpreter, but `uv` is the supported workflow.

---

## Quick start

```bash
# Bare path is shorthand for `rattlescan scan PATH` (1.x compatible)
uv run rattlescan photo.jpg

# Machine-readable output
uv run rattlescan scan photo.jpg --json

# Deep analysis: strings, IOCs/indicators, embedded signatures, trailing data
uv run rattlescan scan suspicious.bin --deep --json

# Scan a directory recursively and print a summary table
uv run rattlescan scan ~/Downloads --recursive --summary --no-color

# Strip embedded metadata atomically (writes photo.cleaned.jpg by default)
uv run rattlescan strip photo.jpg

# Edit EXIF/GPS, PDF/audio/Office tags, or filesystem metadata
uv run rattlescan set photo.jpg --exif Make=MyCamera --gps 37.7749,-122.4194

# Securely overwrite a file (interactive confirmation unless --yes)
uv run rattlescan wipe secret.txt --method dod --verify --yes

# Guided interactive shell (TTY required; scan/strip/edit/wipe with confirmations)
uv run rattlescan interactive
```

---

## Commands

### `scan` (default)

`rattlescan FILE` is expanded to `rattlescan scan FILE`.

```bash
rattlescan scan PATH [PATH ...]
  -r, --recursive          Recurse into directories
      --follow-symlinks    Follow directory symlinks while recursing
      --deep               Deep mode: strings, indicators, embedded signatures, trailing-data checks
      --strings [N]        Print up to N printable strings (default 60 with flag, min length 4)
      --strings-min N      Minimum string length
      --strings-bytes N    Bytes sampled for string extraction (default 4 MiB)
      --indicators         Scan for URLs, emails, IPs, keys/tokens (implied by --deep)
      --explain            Include detailed risk evidence and ByteMap segments
      --hash ALGO          Hash algorithm (repeatable; default sha256, sha1, md5, blake2b)
      --hash-bytes N       Hash only first N bytes (0 = full file; scope is labelled)
      --entropy-blocks N   Entropy profile blocks (default 8; --deep defaults to 16)
      --max-analysis-bytes N
      --max-entries N      Max archive/container entries listed (default 200)
      --no-external-tools  Do not call ffprobe
      --no-plugins         Do not load entry-point extractor plugins
      --json               JSON output
      --csv                CSV output
      --markdown, --md     Markdown output
      --summary [--full]   Compact multi-file summary (with --full also print full reports)
      --single             Treat the first path literally (no expansion)
      --no-color
  -o, --output FILE        Write formatted output to a file
```

**Single file JSON** prints one report object. **Multiple inputs** (or `--summary --json`) print `{"reports": [...], "errors": [...]}`. Missing paths and unreadable inputs produce error entries and exit code `1`.

Sections produced by built-in extractors:

| Section | What it covers |
| --- | --- |
| Filesystem Metadata | lstat/type (symlink, FIFO, directory, device), permissions incl. setuid/setgid/sticky, ownership, hard links, sparse files, UTC timestamps, xattrs, future/inconsistent timestamp warnings |
| File Type Identification | MIME/description via built-in magic signatures + libmagic (when present), family, extension mismatch/missing-extension checks |
| Cryptographic Hashes | Streaming hashes; full or bounded first-N-bytes mode with explicit scope |
| Entropy Analysis | Single-pass **ByteMap**: whole-file entropy/chi-square/printable/null ratios, compressibility probe, multi-scale window segments (text/encoded-text/compressible/opaque/zero-padding/binary), content-defined chunk counts/hashes and heterogeneity warnings |
| Image Metadata | Pillow formats, EXIF (including decimal GPS + orientation names), PNG text chunks, XMP/IPTC where exposed, SVG element/script/network indicators, comments |
| PDF Metadata | pypdf Info dictionary, XMP, pages, encryption, forms/JavaScript/attachments/embedded files, outlines, viewers — parse errors reported as warnings |
| Audio/Video Metadata | mutagen tags and stream info for audio formats; ffprobe stream details for video when available |
| Office Document Metadata | OOXML (DOCX/DOCM/XLSX/XLSM/PPTX/PPTM), ODF, EPUB, legacy OLE via olefile; macros, external relationships, comments, embedded objects, thumbnails, custom properties, DRM/encryption indicators |
| Archive Metadata | ZIP/JAR/APK/WHL/TAR/gzip/bzip2/xz/zstd/7z/RAR (optional py7zr/rarfile); traversal paths, symlinks/devices, duplicates, encryption, zip-bomb ratio, comments, timestamps, APK DEX/ABI/signature info |
| Executable Metadata | ELF/PE/Mach-O/WASM/Java class headers, sections, security flags (NX/PIE/RELRO/canary/ASLR), imports/strings where parsed |
| SQLite Database Metadata | Page size, encoding, tables/schema objects, user_version, freelist, WAL/journal indicators |
| Text & Structured Data | Encoding/newline detection, JSON/TOML/YAML/XML/CSV parsing and schemas, HTML metadata/scripts/forms/links, Markdown front matter and structure |
| Strings | Printable ASCII and UTF-16LE strings with file offsets (deep/`--strings`) |
| Indicators | Regex hits for URLs, emails, IPv4/IPv6, AWS-style keys, private keys, JWTs and other credential-like patterns (heuristic) |
| Generic Binary Analysis | Fallback for any unrecognized file, trailing data after logical end markers (JPEG/PNG/PDF/ZIP), validated embedded file signatures |
| Risk Assessment | Correlated **Evidence Graph** score (0–100, `minimal`/`low`/`suspicious`/`high-risk`), confidence, top reasons, category points, ByteMap summary, content-defined chunks; `--explain` adds the segment map and every evidence rule/offset |

All extractor exceptions are isolated per extractor and reported in `errors` and `<extractor> (error)` sections; they never abort the rest of a scan.

### ByteMap and Risk Assessment

Every regular file gets one shared `FileProfile`, built in a **single streaming pass** and cached on the scan context for entropy, strings, indicators, generic analysis and risk scoring:

- **Whole-file statistics**: Shannon entropy, chi-square uniformity, printable/null ratios, bounded zlib-compressibility probe; full histogram for files ≤ 2 MiB, otherwise deterministic spread samples per 64 KiB window (with the sampling scope explicitly reported).
- **Structural entropy map**: fixed 64 KiB windows merged into segments classified as `text`, `encoded-text` (base64/hex-like), `compressible`, `opaque`, `zero-padding`, `binary`, `low-entropy` or `mixed`. Markers for JPEG/PNG/PDF/ZIP locate logical ends and flag non-whitespace **trailing payloads**.
- **Content-defined chunks**: 4 KiB-atom content-hash boundaries (16–128 KiB chunks) with per-chunk BLAKE2b digests and approximate entropy, capped for huge files.
- **Validated embedded signatures**: signature hits in random data are filtered with format-header validation; ZIP-based containers ignore their own internal local headers.
- **Evidence Graph**: existing extractor warnings/criticals and ByteMap anomalies are normalized into `Evidence` records (rule ID, category, weight, confidence, offset, source), deduplicated, category-capped and combined into a 0–100 risk score. Levels are `minimal` (<12), `low` (<30), `suspicious` (<55) and `high-risk` (≥55). Scores are investigative leads, not proof.

```bash
# Compact risk section in normal output
uv run rattlescan scan suspicious.bin --json

# Full explainability: ByteMap segments + every evidence rule/offset/source
uv run rattlescan scan suspicious.bin --explain --json

# High-signal detections include:
# - archive traversal/zip-bomb/encrypted/special entries
# - PDF JavaScript/embedded files/incremental updates
# - OOXML/legacy Office VBA macros, external relationships, embedded objects
# - PE/ELF/Mach-O high-entropy sections, packers, overlays, missing mitigations
# - SVG/HTML scripts, secret-like indicators, setuid/world-writable files
# - trailing payloads, validated embedded containers/executables, polyglots
# - encoded scripts: base64/hex decode views (UTF-16-aware) and inline
#   `powershell -enc` / `FromBase64String(...)` command arguments
```

---

### `strip`

Lossless/atomic metadata removal driven by **detected content type**, not the filename extension.

```bash
rattlescan strip PATH [PATH ...]
  -i, --in-place           Replace the input atomically (symlink path replaced, target untouched)
  -o, --output FILE        Output path (single input only)
      --output-dir DIR     Output directory (writes <name>.cleaned<ext>)
  -r, --recursive
      --no-keep-icc        Remove embedded ICC colour profiles too
      --no-keep-orientation
                           Do not preserve EXIF Orientation (default keeps it)
      --strip-embedded     Remove trailing/embedded content (JPEG/PNG/WebP trailing bytes;
                           PDF attachments/forms/scripts via page-only rebuild)
      --password PASS      Password for encrypted PDFs
      --dry-run
      --json
      --no-color
```

Output defaults to `<stem>.cleaned<suffix>` next to the input. Writes go to a temporary file in the destination directory, are chmodded to the source mode, and atomically `os.replace`d. Failures never leave partial destination files.

Supported cleaning paths:

| Format family | Behavior |
| --- | --- |
| JPEG | Lossless segment filtering: removes APP1 (EXIF/XMP), APPn, COM; keeps ICC unless `--no-keep-icc`; re-inserts minimal EXIF Orientation when non-default; verifies result with Pillow |
| PNG | Lossless chunk filtering: removes tEXt/zTXt/iTXt/eXIf/tIME; keeps ICC/iCCP by default; preserves animation chunks and non-default orientation as minimal eXIf |
| WebP | Lossless RIFF chunk filtering: removes EXIF/XMP chunks, updates VP8X feature flags, keeps ICC unless disabled |
| SVG | Removes `<metadata>` elements and Inkscape/Sodipodi/Sketch editor namespace attributes |
| GIF/BMP/TIFF/ICO/PSD/AVIF/HEIC and JPEG fallback | Pillow re-encode preserving animation frames, durations, loop and GIF disposal where supported (pixel data preserved, ancillary metadata dropped; this path re-encodes) |
| PDF | pypdf rewrite: clears Info dictionary and XMP metadata while keeping pages/outlines; `--strip-embedded` rebuilds pages only; supports `--password` |
| Audio/video | mutagen tag deletion plus trailing ID3v1/APEv2 tag truncation; unsupported containers (e.g. MKV/AVI) fail with a clear message |
| OOXML | Rewrites ZIP: blanks `docProps/core.xml`, `app.xml`, `custom.xml`; removes thumbnails and their relationships; removes `word/people.xml`; scrubs author/initials/date/rsid attributes from Word XML; scrubs Excel comment authors and person identities; normalizes ZIP timestamps/extra fields/comments |
| ODF | Blanks `meta.xml`; removes `Thumbnails/*`; updates manifest entries; normalizes ZIP metadata |
| EPUB | Strips creator/contributor/publisher/date/rights/description/subject metadata while keeping title/language/identifier (required by EPUB); removes `META-INF/metadata.xml`; normalizes timestamps |
| ZIP/JAR/APK/WHL | Rewrites entries with fixed 1980-01-01 timestamps, clears archive/entry comments and extra fields; refuses encrypted entries |
| gzip | Decompress/recompress with cleared filename/comment/mtime (deflate payload changes but content preserved) |
| TAR/TAR.gz/TAR.bz2/TAR.xz | Rewrites as the original archive style with uid/gid/uname/gname/mtime/pax headers cleared (compressed tar uses a new compressed container) |

**Not supported / caveats:** legacy binary Office (`.doc/.xls/.ppt`), SQLite (no removable metadata tags — use `VACUUM INTO`/SQLCipher/wipe), encrypted ZIP entries, and formats with no dedicated cleaner report a clear failure. OOXML/ODF/EPUB external relationships are *not* removed by `strip` (they are metadata warnings, not embedded tags); remove them manually or via a future link-scrubbing option.

---

### `set`

Edit filesystem metadata and embedded metadata in one command.

```bash
rattlescan set PATH [PATH ...]
  -r, --recursive
      --mtime VALUE        @unix or ISO-8601 (UTC assumed if no zone)
      --atime VALUE
      --chmod OCTAL        e.g. 0644
      --xattr KEY=VALUE    Set xattr (repeatable; Linux user.* etc.)
      --remove-xattr KEY
      --tag KEY=VALUE      Embedded tag (repeatable)
      --remove-tag KEY
      --exif KEY=VALUE     EXIF tag (repeatable)
      --remove-exif KEY
      --gps LAT,LON        Decimal degrees
      --dry-run
      --json
      --no-color
```

Examples:

```bash
rattlescan set notes.txt --mtime 2024-01-01T12:00:00Z --chmod 0600
rattlescan set photo.jpg --exif Make=Leica --exif Artist=Alice --gps 37.7749,-122.4194
rattlescan set photo.jpg --remove-exif Artist
rattlescan set doc.pdf --tag title="Quarterly Report" --tag author="Alice"
rattlescan set song.wav --tag title="Track" --remove-tag artist
rattlescan set report.docx --tag title="New Title" --tag author="Carol"
```

Embedded editing behavior:

- **Audio/video**: mutagen easy interface first, with explicit ID3/MP4 tag mapping fallback; atomic temp-file rewrite.
- **PDF**: pypdf writer; supported keys: `title`, `author`, `subject`, `keywords`, `creator`, `producer`, `creationdate`, `moddate`, `trapped`. Removes Info keys reliably via full dict reassignment.
- **OOXML**: edits `docProps/core.xml` for `title`, `author`/`creator`, `subject`, `keywords`, `comment`/`description`, `category`, `lastmodifiedby`, `revision`, `language`.
- **Images**: lossless JPEG APP1 and PNG eXIf splice for EXIF/GPS; Pillow re-encode fallback for other image formats.
- Symlinks are refused for `set` so a link cannot be used to silently rewrite another file.

---

### `wipe`

Streaming overwrite with safety rails. **Not an SSD/CoW guarantee** — see the caveat below.

```bash
rattlescan wipe PATH [PATH ...]
      --method random|zero|dod|gutmann   (default random)
      --passes N           Pass count for random/zero
      --verify             Read back and verify final pass
      --recursive          Wipe directory contents then remove empty directories
      --dry-run            List what would be wiped; touches nothing
      --no-shuffle-name    Do not rename before unlink
      --force              Allow wiping cwd or its ancestors
  -y, --yes                Skip interactive confirmation
      --json
```

- **Methods**: `random` (1+ passes of `os.urandom`), `zero` (1+ passes of `0x00`), `dod` (0x00, 0xFF, random — DoD 5220.22-M-style, 3 passes), `gutmann` (35 passes).
- **Streaming** in 1 MiB chunks; never allocates a full-file buffer.
- **Verification** reads back the final pass (hash comparison for random, pattern comparison for deterministic passes) before truncation/unlink.
- **Atomicity/durability**: `fsync` each pass and after truncation; directory `fsync` after unlink where supported.
- **Safety refusals**: filesystem root, non-regular files (devices/FIFOs/sockets), directories without `--recursive`, cwd or ancestors without `--force`, non-interactive execution without `--yes`.
- **Symlinks**: the link itself is unlinked; the target is never opened, overwritten or followed.
- **Hard links**: detected and reported in notes; overwriting the inode affects every hard link (existing links remain and still reference the overwritten inode).
- **Name shuffling**: rename to `.wiped-<random>` before unlink by default.

> **Important storage caveat:** overwrite-based wiping cannot ensure erasure on SSDs/NVMe/flash (wear levelling, spare blocks), copy-on-write filesystems (Btrfs/ZFS/APFS), snapshots, backups, journaling/log-structured filesystems, or virtualized/network storage. Use full-disk encryption with key destruction, drive secure-erase/Sanitize commands, or physical destruction when strong guarantees are required. `rattlescan doctor` repeats this warning.

---

### `manifest` and `verify`

Create integrity manifests in JSON or `sha256sum` format and verify them later.

```bash
rattlescan manifest PATH [PATH ...] [-r]
    --algorithm ALGO         Repeatable; default sha256, sha1, md5
    --format json|sha256sum  Default json
    --base DIR               Base directory for stored relative paths (default cwd)
    -o, --output FILE

rattlescan verify MANIFEST [--base DIR] [--json]
```

```bash
# JSON manifest with size, mtime, hashes for every file under data/
uv run rattlescan manifest data --recursive --base data -o manifest.json

# Verify (content changed -> exit 1; mtime-only change reported separately)
uv run rattlescan verify manifest.json --json

# sha256sum-compatible output works with coreutils too
uv run rattlescan manifest data --recursive --base data --format sha256sum -o data/SHA256SUMS
(cd data && sha256sum -c SHA256SUMS)
uv run rattlescan verify data/SHA256SUMS --base data --json
```

Verification reports `checked`, `missing`, `modified`, `mtime_changed` (content same, mtime different), and `errors`. Relative paths in a sha256sum file resolve against the manifest's directory by default; `--base` overrides.

---

### `compare`

Diff metadata between two scan reports (files of the same type or different types):

```bash
rattlescan compare LEFT RIGHT [--deep] [--strings N] [--indicators]
    [--no-external-tools] [--no-plugins] [--json] [--markdown] [-o FILE]
```

Shows `added`, `removed`, and `changed` fields grouped by section. `--json` returns `{"left", "right", "differences", "errors"}`. Exit code is `1` if either scan reported errors.

---

### `timeline`

Collect MACB timestamps (`mtime`, `atime`, `ctime`, plus `btime` where the platform exposes it) for files under paths:

```bash
rattlescan timeline PATH [PATH ...] [--since TIME] [--until TIME] [--json] [-o FILE]
```

Times accept `@unix` or ISO-8601; `--since` must not be after `--until`. Filesystem traversal does not follow directory symlinks.

---

### `carve`

Bounded signature carving of embedded objects:

```bash
rattlescan carve FILE [-o OUTPUT_DIR] [--dry-run] [--max-size BYTES] [--max-items N] [--json]
```

Supported signatures: JPEG, PNG, GIF, PDF, ZIP, gzip, ELF, SQLite. Bounded formats use end markers (JPEG EOI, PNG IEND, GIF trailer, PDF %%EOF, ZIP EOCD); unbounded formats carve to EOF or `--max-size` and are marked `bounded: false`. Outputs are named `carved_<8hex offset><ext>`. Over-size objects are skipped with an error entry. The input is read into memory (up to `--max-size` per object, capped at 64 MiB items / 100 items by default); for very large disk images consider `dd`/`photorec`/bulk_extractor workflows.

---

### `doctor` and `extractors`

```bash
rattlescan doctor [--json]
rattlescan extractors [--no-plugins] [--json]
```

`doctor` reports Python/OS/runtime versions, dependency availability (click, rich, rich-click, Pillow, pypdf, mutagen, olefile, python-magic/libmagic, py7zr, rarfile, zstandard), external tools (`file`, `ffprobe`, `exiftool`, `mediainfo`, `7z`), wipe caveats, and suggested installs. `extractors` lists built-in and entry-point plugin extractors.

---

### `interactive`

Launch the hardened, menu-driven interactive shell:

```bash
rattlescan interactive [PATH] [--no-color]
```

- **TTY required**: refuses to start when stdin is not an interactive terminal so scripts cannot accidentally hang on prompts; use the non-interactive subcommands for automation.
- **Full menu coverage**: scan deep/shallow, strip metadata (copy/output/in-place), edit filesystem/tag/EXIF/GPS metadata, compare files, create/verify manifests, timeline, carve, doctor, extractors, set the active target path, help, quit.
- **Hardened input/output**: Click validates choices, paths, timestamps, octal modes, GPS, and key=value assignments; user-supplied paths/messages are stripped of ANSI escapes, C0/C1 controls and bidi overrides before rendering with Rich.
- **Destructive-action guards**:
  - In-place stripping shows the exact resolved path and requires a non-default confirmation; symlink/non-regular in-place targets are refused.
  - Existing output destinations require overwrite confirmation.
  - Wipe prints the storage caveat (SSD/CoW limitations) and a dry-run preview first; permanent deletion requires confirming, then typing the literal word `WIPE`. Directories require explicit recursive confirmation.
- **Safe loop**: exceptions inside a chosen action are reported as errors and return to the menu; Ctrl-C/EOF exits cleanly; no shell is invoked and paths are handled as `Path` objects.

The interactive shell and all CLI help/error panels are styled by `rich-click` on top of Click; scan/report rendering uses Rich tables and panels.

---

## JSON report model

Every scan produces a `ScanReport`:

```json
{
  "tool": "rattlescan",
  "generated_at": "2026-01-01T00:00:00+00:00",
  "path": "/abs/path/photo.jpg",
  "size": 12345,
  "sections": [
    {
      "name": "Image Metadata",
      "source": "image",
      "items": [
        {"label": "Format", "value": "JPEG"},
        {"label": "GPS Coordinates", "value": "37.774900, -122.419400", "severity": "warning", "detail": "Precise location embedded in image metadata"}
      ]
    }
  ],
  "errors": []
}
```

- `Item.severity` is `info` (omitted from JSON when info), `warning`, or `critical`.
- Values are recursively JSON-safe (`Path`, `bytes`, sets/dataclasses handled by `jsonable`).
- Compare output uses stable diff entries; strip/wipe/set/carve/verify/timeline use dedicated dataclass-derived JSON shapes documented by tests.

---

## Extractor plugin API

Third-party packages can add extractors via the `rattlescan.extractors` entry-point group:

```toml
[project.entry-points."rattlescan.extractors"]
myformat = "my_package.extractor:extract"
```

```python
# my_package/extractor.py
from pathlib import Path
from rattlescan.context import ScanContext
from rattlescan.models import Section

def extract(path: Path, ctx: ScanContext):
    # ctx.detection is populated before extractors run (mime, family, format_id, extension checks)
    section = Section("My Format Metadata", source="myformat")
    if ctx.format_id != "myformat":
        return None
    section.add("Field", "value")
    section.warn("Interesting", "something to review", "optional detail")
    return section
```

A plugin may return:

- a `Section`
- an iterable of `Section`s / mappings
- a mapping of `label -> value` (wrapped in a section named after the plugin)
- `None` to skip

Plugins are enabled by default and can be disabled with `--no-plugins` on scan/compare/extractors. Load or runtime exceptions are recorded in `report.errors` and as `<plugin> (error)` sections; they never abort scanning.

---

## Architecture

```
src/rattlescan/
├── __init__.py / __main__.py     version, module entrypoint
├── cli.py                        Click + rich-click CLI, subcommand dispatch, rich/JSON/CSV/Markdown output
├── interactive.py                hardened Rich/Click interactive menu shell
├── context.py                    ScanOptions / ScanContext
├── models.py                     Item / Section / Detection / ScanReport data model
├── detection.py                  built-in signatures + libmagic + ZIP container probing + extension rules
├── scanner.py                    single/multi-file orchestration and non-regular-file safety
├── formatting.py                 Rich panels/tables, Markdown, CSV, JSON helpers
├── analysis/                     ByteMap streaming profile + Evidence/Risk graph engine
├── extractors/                   16 built-in extractors + registry/plugin loader
├── cleaners/                     type-dispatched metadata stripping (image, PDF, audio, office, archive)
├── editor.py                     filesystem + embedded metadata edits, atomic rewrites
├── wiper.py                      streaming overwrite, verification, safety guards
├── manifest.py                   hash manifests + sha256sum compatibility + verification
├── diff.py                       metadata comparison
├── timeline.py                   MACB filesystem timelines
├── carve.py                      bounded signature carving
├── doctor.py                     environment/capability diagnostics
└── utils.py                      paths, timestamps, modes, text heuristic, atomic writes
```

Design choices:

- **`src/` layout** with a single importable package, typed dataclasses and `py.typed`.
- **Click + rich-click + Rich CLI**: `rich-click` renders the Click command/option help panels; Rich renders reports/tables; JSON/CSV/Markdown remain plain data for automation.
- **Dependency isolation**: optional libraries (`olefile`, `mutagen`, `pypdf`, Pillow, `python-magic`, `py7zr`, `rarfile`, external tools) are probed; missing optional capabilities degrade gracefully while required runtime deps are pinned in `pyproject.toml`.
- **Detection before extraction**: `run_extractors` populates `ctx.detection` before any extractor runs, so dispatch never depends on import/registration order.
- **Atomic mutations**: `strip`, embedded `set` and `wipe` never write in place without temp files or streaming; mode bits are preserved for rewrites.
- **Safety over convenience**: symlinks are handled explicitly, non-regular files are not opened, wipe refuses device/FIFO/root/cwd paths, and destructive actions document their limits.
- **Output is data**: structured models serialize to JSON/CSV/Markdown; Rich is only a presentation layer (and can be disabled with `--no-color`).
- **Extensibility**: entry-point extractor plugins with error isolation.

---

## Development

```bash
uv sync
uv run pytest -q
uv run pytest --cov=rattlescan --cov-report=term-missing
uv run ruff check src tests
uv run ruff format --check src tests
uv build

# Performance/memory benchmark: ByteMap vs legacy entropy path
uv run python benchmarks/benchmark_scan.py --size-mb 8 --repeats 3 --legacy
```

The test suite generates synthetic fixtures (JPEG/PNG with EXIF/text, PDFs, WAV with ID3, OOXML/ODF/EPUB, ZIP/TAR/gzip/WebP/SQLite, composite carving inputs) and covers detection, every extractor family, lossless cleaners, metadata editing (fs/EXIF/GPS/PDF/audio/OOXML), ByteMap classification/validation/trailing detection/caching, Evidence Graph scoring/category caps, risk output with `--explain`, wiper safety/verification/methods/Gutmann sequence, manifests, diffs, timelines, carving, formatting, Click CLI exit codes/JSON output, interactive shell flows/hardening, and plugin loading/error isolation.

See [`REVIEW.md`](REVIEW.md) for the full review of the 1.x implementation, the 2.0 upgrade summary, and a prioritized feature roadmap.

---

## Limitations and security notes

- **Heuristic indicators/strings/entropy and the risk score** are lead generators, not proof. The Evidence Graph is explainable static correlation, not a malware verdict; verify findings with specialist tools and sandboxed dynamic analysis before relying on them.
- **Metadata stripping is not content sanitization.** Text, images, active scripts/macros inside documents, external relationships, PDF JavaScript (when cloning without `--strip-embedded`), and Office comments remain unless documented as removed. Use `--strip-embedded` for PDF page-only rebuild or sanitize with dedicated tools when adversarial content is a concern.
- **Carving is linear signature scanning**, not filesystem-aware undelete; fragmented files will be truncated/false-positive.
- **Timeline coverage** is limited to filesystem metadata (`ctime`/`mtime`/`atime`, `btime` if exposed); Linux does not expose birth time via standard `stat()` on all filesystems.
- **Wipe guarantees** are limited by modern storage as described above. Rattlescan refuses to pretend otherwise; `doctor` and `wipe` report this caveat.
- **Encrypted/DRM content** is detected where parsers expose it, but password-protected PDFs require `--password` for stripping and editing; encrypted ZIP entries are refused for rewriting; DRM-protected media is not bypassed.
- **External tools** (`ffprobe`, `file`, `exiftool`, etc.) may be invoked by name from `PATH`; `--no-external-tools` disables ffprobe during scans. No external tool is required for core functionality.
- **Platform notes**: xattrs depend on OS/filesystem support; `st_birthtime` is platform-dependent; Windows-specific behaviors are untested.
