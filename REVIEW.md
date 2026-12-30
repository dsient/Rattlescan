# Rattlescan 1.x Review, 2.x Conversion, and Roadmap

This document records what the original 1.0 implementation did, the concrete defects found during the rewrite, what 2.0 implements, and where the tool should go next.

---

## 1. Baseline: what 1.0 actually was

Rattlescan 1.0 (`setup.py`, `requirements.txt`, `rattlescan/cli.py`, committed `dist/` and `__pycache__/`) was a single ~400-line script that:

1. Accepted one path and printed filesystem metadata, MIME/type info, MD5/SHA-1/SHA-256, first-1-MiB entropy, and extension-selected EXIF/PDF/audio metadata.
2. Then **always** opened an interactive cleaning/wipe menu (pytermgui if installed, fallback `input()`), from which the user could clean a copy, overwrite the original, or run a 3-pass wipe.

The rewrite kept the `rattlescan FILE` shorthand but replaced the script with a typed package, structured data model, 15 extractors, type-dispatched cleaners, editor, safe wiper, and analysis commands.

---

## 2. Findings in 1.0

### 2.1 Correctness and UX

| Finding | Impact |
| --- | --- |
| `import magic` was unconditional even though `get_file_type_info` caught `ImportError` with a "not installed" path | Without libmagic the script crashed at startup; the graceful fallback was dead code |
| `--clean` and `--wipe` were advertised in the usage message and never parsed; the interactive menu always ran after every scan | Broke scripting/pipelines; misleading help; no non-interactive operation |
| Usage text referenced `python metadata_extractor.py`, not the installed `rattlescan` entry point | Wrong documentation/help |
| Dispatch was by filename extension only, with a tiny expected-extension map | Misnamed/corrupt/missing-extension files were missed or misclassified; no extension-mismatch warnings for most types |
| `get_image_exif_metadata` called `img._getexif()` twice, returned raw GPS rationals, returned `None` on `IOError` silently, and had no XMP/IPTC/comment/orientation interpretation | Double work; silent failure; unusable coordinates |
| `get_file_system_metadata` used `os.stat` (followed symlinks), `datetime.fromtimestamp` local naive times, `mode_to_string` without type/special bits, no xattrs, Linux birthtime always "N/A", no ctime/mtime sanity warnings | Unsafe/incomplete forensic metadata; ambiguous timestamps; missed symlink targets |
| Entropy sampled only the first 1 MiB and presented it without scope; no byte distribution/profile | Misleading for large or partially encrypted files; no way to spot appended/embedded data |
| Broad `except Exception` blocks turned failures into inline "Error" text; hash failures returned an error key inside metadata | Errors looked like ordinary metadata; no exit-code contract; no per-extractor isolation |
| Raw ANSI escapes and manual `ljust` alignment | Broken layout with emoji/wide characters; no `--no-color`, CSV, JSON, or Markdown |
| No type hints, tests, CI, or lockfile; stale `dist/` artifacts and committed `__pycache__/` (Python 3.13 bytecode) | Unreproducible installs, stale packaging, no verification |
| `setup.py` declared Python >=3.8 with older dependency floors and `PyPDF2`/`pytermgui`; publish workflow used Python 3.13 + `pip install build` + `python -m build` with no tests/lint | Legacy packaging and unsupported/unpinned dependency path |

### 2.2 Metadata cleaning defects

| Cleaner | Finding |
| --- | --- |
| Image (`clean_image_metadata`) | Used `Image.new` + `putdata(list(img.getdata()))`; destroyed palettes, animation, ICC profiles, EXIF orientation and other container data; recompressed JPEG at Pillow defaults; saved in place while the source image was still open; no atomic replace, backup, mode preservation, or symlink safety; extension-limited |
| PDF (`clean_pdf_metadata`) | Used deprecated `PyPDF2`; rebuilt from pages only, dropping outlines/forms/attachments/JavaScript; no encryption/password handling; no XMP handling; always wrote `.cleaned.pdf` even for "overwrite" then manually `os.replace`d; no error isolation |
| Audio (`clean_audio_metadata`) | Extension-limited; printed success even when no tags existed; copied with `copy2`; no explicit ID3v1/APEv2 trailing-tag handling; no atomic replace |
| Office/EPUB/ODF/ZIP/TAR/gzip | No support at all |
| Symlinks | Cleaners followed symlinks and could overwrite/read unexpected targets |

### 2.3 Secure wipe defects

| Finding | Impact |
| --- | --- |
| `secure_wipe_file` allocated `os.urandom(sz)` and `bytes([0xFF] * sz)` for the full file per pass | O(file size) memory; large-file OOM |
| Pass pattern was random, `0xFF`, random for `passes=3`, labeled "DOD 5220.22-M 3-pass" | Inaccurate claim (DoD 5220.22-M is not simply random/FF/random in all interpretations and modern guidance does not treat overwrite as absolute) |
| Followed symlinks (`open`/`getsize`) and had no lstat/type checks | Could corrupt a symlink target or hang on FIFO/device |
| No verification read-back, no truncate, no directory fsync, no rename before unlink, no dry-run, no confirmation of cwd/root/ancestor, no recursive directory support | No way to check overwrite success; accidental deletion hazards |
| No hard-link or SSD/CoW caveat | Users could believe data was unrecoverable when snapshots/flash remapping/journal copies still existed |
| No non-interactive mode (`--yes`); confirmation was only in the interactive menu | Not automatable and easy to bypass |

### 2.4 Feature gaps relative to the stated goal

- No analysis for executables, archives, Office/ODF/EPUB, SQLite, SVG, HTML/JSON/TOML/XML/CSV/Markdown, embedded signatures, trailing data, strings, or indicator/IOC patterns.
- No hash manifests/verification, metadata diffing, filesystem timeline, carving, or environment diagnostics.
- No metadata editing at all (only destructive cleaning).
- No plugin/extensibility mechanism.
- No structured output for automation.

---

## 3. What 2.0 implements

### 3.1 Packaging and tooling

- Replaced `setup.py`/`requirements.txt` with `pyproject.toml` using **`uv_build`** (`requires-python = ">=3.14"`), `uv.lock`, `.python-version` (`3.14`), and `src/` layout.
- Removed legacy `rattlescan/` script directory, `dist/` artifacts, and committed `__pycache__`.
- Runtime dependencies: `mutagen`, `olefile`, `pillow`, `pypdf`, `python-magic`, `rich`.
- Optional `archives` extra: `py7zr`, `rarfile` (zstd validation optionally uses `zstandard` if installed).
- Dev group: `pytest`, `pytest-cov`, `ruff`.
- Version bumped to **2.0.0**, then **2.1.0**, **2.2.0** for the ByteMap/risk engine, and **2.2.1** for cleanup/hardening; `py.typed` included in the wheel; `uv build` verified.
- **2.2.1 cleanup/hardening**: stream unchanged OOXML/ODF/EPUB ZIP parts instead of loading them into memory, remove dead cleaner/formatter code, preflight embedded edit support before applying filesystem metadata, validate hash algorithms and finite timestamps, accurate `strip --dry-run` support checks (including SQLite/unsupported formats), and ASCII-clean CLI/output strings.
- CLI built on **Click + rich-click + Rich** (2.1.0) with a Rich-styled command/help experience; `rattlescan` console script and `python -m rattlescan` both work. The legacy `rattlescan FILE` shorthand still scans.
- **Hardened interactive CLI** (`rattlescan interactive`) added in 2.1.0: TTY-required menu shell covering scan/strip/edit/compare/manifest/verify/timeline/carve/wipe/doctor/extractors, control-sequence-safe rendering, validated prompts, non-default confirmations, dry-run wipe preview and literal `WIPE` confirmation.
- Runtime dependencies include `click` and `rich-click` alongside `rich`.
- Updated GitHub Actions release workflow for uv/Python 3.14 build + GitHub Release creation on version tags + trusted PyPI publishing; added CI workflow for lint/format/test/coverage/build.

### 3.2 Core data and detection

- `models.py`: `Item` (label/value/severity/detail), `Section`, `Detection`, `ScanReport` with recursive JSON conversion and severity helpers.
- `detection.py`: built-in magic signature table (independent of libmagic), optional libmagic enrichment, ZIP container probing for OOXML (`docx/docm/xlsx/xlsm/pptx/pptm`), ODF, EPUB, JAR, APK, plus RIFF/ISO-BMFF/TAR/PE/Mach-O/Java-class/ELF/SQLite/audio/video/archive signatures. Content-based extension mismatch/missing-extension checks.
- `scanner.py`: safe handling of directories, symlinks, broken symlinks, FIFOs, sockets, and devices - never blocks reading special files; per-extractor exception isolation; detection populated before any extractor runs (fixing an ordering hazard discovered when cleaners imported extractor modules).

### 3.3 Extractors (15 built-ins)

`filesystem`, `filetype`, `hashes`, `entropy`, `image`, `pdf`, `media`, `office`, `archive`, `executable`, `database`, `text`, `strings`, `indicators`, `generic`.

Highlights:

- **Universal coverage**: every regular file gets filesystem + type + hashes + entropy; unknown types get generic analysis, first-byte hex, trailing-data warnings, optional embedded signatures/strings/indicators.
- **Filesystem**: lstat semantics, symlink target info, special/ownership bits, hard links, sparse files, UTC timestamps, xattrs, future/inconsistent timestamp warnings.
- **Entropy**: full or bounded sample with explicit scope, printable/null ratios, chi-square, block profile, deep evenly spaced 64 KiB windows for large files, heterogeneity warning.
- **Image**: Pillow metadata, EXIF with orientation names and decimal GPS (fixed DMS conversion bug), comments, PNG text chunks, XMP/IPTC where exposed, SVG element/script/network indicators.
- **PDF**: pypdf Info/XMP, pages/encryption, forms/JavaScript/attachments/embedded files/outlines/viewer preferences.
- **Office**: OOXML core/app/custom props, macro (`vbaProject.bin`), thumbnails, embedded objects, external relationships, comments/headers/footers; ODF metadata; EPUB OPF metadata/DRM; legacy OLE streams + properties via olefile.
- **Archives**: ZIP/JAR/APK/WHL/TAR/gzip/bzip2/xz/zstd/7z/RAR; traversal/absolute paths, symlinks/devices, duplicates, encryption, zip-bomb heuristics, comments/timestamps, APK DEX/ABI/signature details; fixed JAR/APK falling through to generic archive handling.
- **Executables**: ELF/PE/Mach-O/WASM/class parsing with sections and hardening flags.
- **SQLite**: page size, encoding, schema objects/tables, user_version, freelist, journal/WAL checks.
- **Text/structured**: encoding/newlines, JSON/TOML/YAML/XML/CSV parsing and schema summary, HTML title/meta/scripts/forms/links, Markdown front matter/headings.
- **Deep mode**: strings with offsets/encodings, heuristic URL/email/IP/credential indicators, embedded signature scan, trailing data after JPEG/PNG/PDF/ZIP logical ends.
- **Plugins**: entry-point group `rattlescan.extractors` with result normalization and error isolation; disable with `--no-plugins`.

### 3.4 Cleaners (`strip`)

All writes are temp-file + mode preserve + atomic `os.replace`; destination parent directories are created; failures leave no partial output. Dispatch uses detected content type.

- **JPEG**: lossless segment filtering (APP1/EXIF/XMP, APPn, COM removed; ICC kept by default; optional minimal EXIF Orientation reinsertion; Pillow verify; optional trailing-byte removal).
- **PNG**: lossless chunk filtering (text/zTXt/iTXt/eXIf/tIME removed; ICC kept by default; orientation preserved; trailing removed on request; Pillow verify).
- **WebP**: lossless RIFF chunk filtering with VP8X flag updates.
- **SVG**: metadata removal + editor namespace attribute stripping.
- **Other images**: Pillow re-encode with animation preservation where possible; explicitly reports re-encode method.
- **PDF**: pypdf clone clears Info + XMP + trailer `/Info`; `--strip-embedded` rebuilds pages only; `--password` support.
- **Audio/video**: mutagen tag deletion + ID3v1/APEv2 truncation; unsupported containers report failure.
- **OOXML**: blanks core/app/custom props, removes thumbnails + rels + people.xml, scrubs author/date/rsid attributes in Word XML, Excel comment authors and person identities, normalizes ZIP timestamps/extra/comments.
- **ODF/EPUB**: metadata blanking/removal while preserving required EPUB title/language/identifier; thumbnail cleanup; ZIP normalization.
- **ZIP/TAR/gzip**: timestamp/owner/comment/header sanitization; encrypted ZIP entries refused; compressed TAR variants supported.

### 3.5 Metadata editor (`set`)

- Filesystem: mtime/atime (`@unix` or ISO-8601), chmod, xattr set/remove, symlink refusal.
- Embedded: audio/video tags (mutagen, ID3/MP4), PDF Info fields, OOXML core properties, image EXIF tags and GPS with lossless JPEG/PNG splice; removal options for tags/EXIF/xattrs.
- Atomic temp-file rewrites for embedded changes.

### 3.6 Wipe (`wipe`)

- Streaming 1 MiB passes; random/zero (configurable passes), DoD-style 3-pass, 35-pass Gutmann.
- Read-back verification (random hash or deterministic pattern comparison) before truncate/unlink; fsync per pass + directory fsync.
- Dry-run, interactive confirmation or `--yes` (refuses non-interactive without it).
- Symlink unlink-only (target untouched), hard-link notes, non-regular refusal, recursive directory support, cwd/ancestor/root refusal guarded by `--force`, name shuffling before unlink.
- Environment/SSD/CoW caveat in both docs and `doctor`.

### 3.7 Analysis and utility commands

- `manifest`/`verify`: JSON manifests (size, mtime, multiple hashes) and `sha256sum`-compatible output; verification reports missing/modified/mtime-only changes; `--base` resolution.
- `compare`: structured metadata diff (`added`/`removed`/`changed`) with tables/JSON/Markdown.
- `timeline`: MACB timestamp collection with `--since`/`--until` filtering and validation.
- `carve`: bounded signature carving with dry-run, output directory, max size/max items; fixed output naming (`carved_<offset><ext>`).
- `doctor`: dependency/module/libmagic/external-tool/version diagnostics and wipe warning.
- `extractors`: list built-in/plugin extractors.
- Output: Rich panels/tables, JSON for every command, scan CSV/Markdown, summary/full, `-o` output for reports/timeline/compare.
- Interactive shell (`interactive`): Click-driven prompts and Rich rendering, safe display of user paths, isolated error handling, and multi-step destructive confirmations (in-place strip confirmation; wipe caveat + preview + typed `WIPE`).

### 3.9 2.2.0 ByteMap and Evidence Graph risk engine

- **Single-pass profile** (`analysis/profile.py`, cached as `ctx.profile`): one sequential read computes whole-file entropy/chi-square/printable/null ratios, compressibility, 64 KiB window statistics merged into structural segments (`text`, `encoded-text`, `compressible`, `opaque`, `zero-padding`, `binary`, `low-entropy`, `mixed`), 4 KiB-atom content-hash chunks with BLAKE2b digests, bounded prefix/encoded samples, trailing-data markers for JPEG/PNG/PDF/ZIP, and validated embedded signatures. Fixed memory: bounded segments/chunks plus prefix; total file still streamed.
- **Extractor refactor**: `entropy`, `generic`, `indicators` and `strings` now consume the shared profile instead of reopening the file; entropy reports ByteMap classes, compressibility, chunks and sampling scope. Generic trailing/embedded analysis uses validated profile results.
- **Evidence Graph** (`analysis/risk.py` + `extractors/risk.py`): existing section warnings/criticals map to normalized `Evidence` rules (archive traversal/zip-bomb, PDF JS/attachments, Office macros/external links, PE/ELF packer/high-entropy/overlay/hardening, image scripts/GPS, secret indicators, filesystem setuid/world-writable, extension mismatch, HTML scripts). Profile-derived rules add trailing payloads, validated embedded containers/executables/polyglots, opaque/high-entropy anomalies, heterogeneous maps, encoded texture, UTF-16-aware base64/hex decoded payloads and inline `powershell -enc` / `FromBase64String` commands.
- **Scoring/output**: deduped evidence, per-category caps (e.g. entropy 3.0, structure 4.5, script 4.5), bounded exponential score (`100*(1-exp(-points/5))`), levels minimal/low/suspicious/high-risk, confidence, top reasons, category points, ByteMap summary and chunks. `scan --explain` adds segment descriptions and per-evidence rule/offset/source/source weight. Risk Assessment is a built-in extractor section and appears in JSON/CSV/Markdown/CLI.
- **Benchmark** (`benchmarks/benchmark_scan.py`): on 8 MiB synthetic files, the legacy entropy path (256× `bytes.count` + 8 profile blocks) took ~4.7-4.9 s; the new streaming ByteMap profile took ~0.35-0.41 s and full scans ~0.5-0.96 s (whole pipeline 5-10× faster than legacy entropy alone), with ~3.4-4.4 MiB peak traced allocation.
- **Tests**: new `tests/test_profile_risk.py` covers classification, deterministic chunks, signature validation/decoy rejection, trailing payload vs PDF whitespace, single-build sharing, category caps/dedupe/ranking, clean PDF/random minimal verdicts, archive/macro/polyglot evidence, encoded script decoding, and CLI `--explain` output.

### 3.8 Tests and verification

- Synthetic fixture suite (`tests/conftest.py`) generates JPEG/PNG with EXIF/text/comment, PDFs, WAV + ID3, DOCX/DOCM, ODT, EPUB, ZIP with traversal/comment, SQLite, JSON/HTML/Markdown/SVG, mislabeled PDF, unknown blob, gzip, TAR, and a PNG+JPEG+PDF composite.
- Tests cover detection/content probing/extension mismatch, all extractor families and deep analysis, lossless cleaners (JPEG/PNG/WebP/animated GIF/PDF/audio/OOXML/ODF/EPUB/SVG/gzip/ZIP/TAR), editor (fs/EXIF/GPS/PDF/audio/OOXML no-op/mode/FIFO refusal), wiper safety/methods/canonical Gutmann/verify/recursive/cwd refusal, manifests, diff, timeline, carve, doctor, formatting serializers, plugin loading/error isolation, Click CLI subcommands/exit codes/JSON output, interactive shell flows/hardening, and `python -m rattlescan`.
- Commands run successfully: `uv run pytest`, `uv run ruff check src tests`, `uv run ruff format --check src tests`, `uv build`.

---

## 4. Prioritized roadmap

### Near-term (high value, low risk)

1. **ExifTool adapter mode**: detect `exiftool` (already in `doctor`), optionally delegate deep metadata extraction/certain format cleaning when installed, while keeping pure-Python defaults.
2. **OOXML/ODF/EPUB link/active-content scrubbing**: `strip --scrub-links`/`--scrub-active` to remove external relationships, comments, tracked changes, embedded objects, and macros with explicit details (current strip intentionally focuses on metadata).
3. **Streaming carve**: switch `carve` to chunked scanning with overlap for very large disk images; add filesystem-aware mode (extents/free-space) as a separate feature.
4. **Wipe hardening**: `--method dod7`/NIST-style multi-pass presets with exact pass tables, post-wipe free-space/rename handling, better hard-link refusal policy, optional `shred`/`blkdiscard` guidance, and a `--json` field stating guarantees/caveats.
5. **Plugin cleaner/editor API**: entry-point groups for cleaners and embedded editors, mirroring extractor plugins.
6. **Manifest signing**: optional Ed25519/HMAC signatures (or detached `minisign`/`age` integration) and manifest diffing between snapshots.

### Medium-term

7. **Adversarial/forensic additions**: YARA rule scanning; magic/entropy-guided hidden-data heuristics; LSB stego chi-square/RS analysis; Office/PDF embedded-object extraction; EXIF thumbnail extraction and comparison; document revision/tracked-change detection.
8. **More format extractors**: email (`.eml`/`.msg`), calendar/vCard, subtitle/metadata containers, fonts (name tables/licensing), disk images/partitions, CAD/3D, certificates/keys (X.509, PKCS#12 metadata), Git objects, browser databases (bookmarks/history/cookies), Registry hives.
9. **Media depth**: optional `ffprobe` structured stream/format parsing for video/audio (currently only availability + mutagen tags), subtitle/attachment streams, frame/codec anomalies.
10. **Geolocation exports**: GeoJSON/KML/GPX export from GPS-bearing images; reverse-geocode only via optional network opt-in; map-friendly timeline.
11. **Batch/reporting**: HTML report bundles, SARIF output for CI, scan profiles/config files, ignore rules, saved query/filter expressions, watch mode for directories.
12. **Deduplication**: fuzzy/similarity hashing (ssdeep/TLSH-style), perceptual hashes for images, duplicate finder with hardlink/symlink reporting.

### Longer-term / platform-dependent

13. **Secure wipe on modern storage**: integrate filesystem-specific secure erase (NVMe Sanitize/Crypto Erase, `blkdiscard`, Btrfs/ZFS snapshot awareness) with explicit capability detection rather than claiming overwrite guarantees.
14. **Full-disk/raw-image scanning**: partition tables, filesystem parsing (ext4/NTFS/FAT/exFAT/APFS), deleted-file carving, timeline merging.
15. **Threat-intel lookups (opt-in, privacy-preserving)**: hash reputation providers, VirusTotal integration via user-supplied key, offline IOC rule packs; never upload content by default.
16. **Interactive TUI**: 2.1.0 provides a Rich/Click menu shell; an optional full-screen Textual UI for browsing sections/warnings/previews remains a future enhancement and not a dependency of core.
17. **Cross-platform hardening**: Windows ADS/zone identifier/EFS/alternate streams, macOS xattrs/resource forks/codesign metadata, Linux capabilities/ACLs (currently xattrs are generic).
18. **Performance**: parallel hashing/extraction for many files, memory-mapped parsing for huge containers, optional libmagic batching, progress bars for recursive scans.

---

## 5. Notes and non-goals

- Rattlescan is a triage/forensics utility, not an anti-forensics guarantee or a sandbox. Parsing untrusted files happens in-process with third-party parsers; run high-risk samples in an isolated environment or container.
- Wipe overwrite passes cannot guarantee erasure on SSDs/flash/CoW/snapshotted storage; documentation and `doctor` state this explicitly.
- The intentionally deleted `LICENSE` file was not restored.
