"""Extractor registry.

Built-in extractors are registered here. Third-party packages can contribute
extractors via the ``rattlescan.extractors`` entry-point group::

    [project.entry-points."rattlescan.extractors"]
    myformat = "my_package.extractor:extract"

A plugin receives ``(path: Path, ctx: ScanContext)`` and may return a
``Section``, an iterable of sections, a mapping of label -> value, or ``None``.
"""

from __future__ import annotations

import importlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from importlib.metadata import entry_points
from pathlib import Path
from typing import Any

from rattlescan.context import ScanContext
from rattlescan.models import Item, ScanReport, Section

ExtractorFunc = Callable[[Path, ScanContext], Any]


@dataclass(slots=True)
class ExtractorSpec:
    name: str
    func: ExtractorFunc
    description: str = ""
    plugin: bool = False


_REGISTRY: dict[str, ExtractorSpec] = {}
_BUILTINS_LOADED = False
_PLUGINS_LOADED = False

BUILTIN_MODULES = (
    "rattlescan.extractors.filesystem",
    "rattlescan.extractors.filetype",
    "rattlescan.extractors.hashes",
    "rattlescan.extractors.entropy",
    "rattlescan.extractors.image",
    "rattlescan.extractors.pdf",
    "rattlescan.extractors.media",
    "rattlescan.extractors.office",
    "rattlescan.extractors.archive",
    "rattlescan.extractors.executable",
    "rattlescan.extractors.database",
    "rattlescan.extractors.text",
    "rattlescan.extractors.strings",
    "rattlescan.extractors.indicators",
    "rattlescan.extractors.generic",
    "rattlescan.extractors.risk",
)


def register(
    name: str, func: ExtractorFunc, description: str = "", *, plugin: bool = False
) -> None:
    if name in _REGISTRY and not plugin:
        # Allow explicit re-registration (useful in tests), but keep order.
        _REGISTRY[name] = ExtractorSpec(name, func, description, plugin)
        return
    _REGISTRY[name] = ExtractorSpec(name, func, description, plugin)


def load_builtin_extractors() -> None:
    global _BUILTINS_LOADED
    if _BUILTINS_LOADED:
        return
    _BUILTINS_LOADED = True
    for module_name in BUILTIN_MODULES:
        importlib.import_module(module_name)


def load_plugins() -> list[str]:
    """Load entry-point extractors; returns a list of load error messages."""
    global _PLUGINS_LOADED
    if _PLUGINS_LOADED:
        return []
    _PLUGINS_LOADED = True
    errors: list[str] = []
    try:
        eps = entry_points(group="rattlescan.extractors")
    except Exception as exc:  # pragma: no cover
        return [f"could not enumerate extractor plugins: {exc}"]
    for ep in eps:
        try:
            func = ep.load()
            if not callable(func):
                errors.append(f"plugin {ep.name!r} is not callable")
                continue
            register(f"plugin:{ep.name}", func, f"Entry-point plugin {ep.value}", plugin=True)
        except Exception as exc:  # pragma: no cover - depends on installed plugins
            errors.append(f"plugin {ep.name!r} failed to load: {exc}")
    return errors


def list_extractors(include_plugins: bool = True) -> list[ExtractorSpec]:
    load_builtin_extractors()
    if include_plugins:
        load_plugins()
    return list(_REGISTRY.values())


def _normalize_result(name: str, result: Any) -> list[Section]:
    if result is None:
        return []
    if isinstance(result, Section):
        return [result]
    if isinstance(result, Mapping):
        return [Section(name, [Item(str(k), v) for k, v in result.items()])]
    if isinstance(result, Iterable) and not isinstance(result, str | bytes):
        sections: list[Section] = []
        for entry in result:
            sections.extend(_normalize_result(name, entry))
        return sections
    return [Section(name, [Item("Result", result)])]


def run_extractors(path: Path, ctx: ScanContext, report: ScanReport) -> None:
    """Run every registered extractor in registration order."""
    load_builtin_extractors()
    if ctx.detection is None:
        # Populate detection before any extractor runs; several extractors
        # dispatch on ctx.family/ctx.format_id rather than reading the file.
        from rattlescan.detection import detect_file

        ctx.detection = detect_file(path)
    if ctx.options.plugins:
        for error in load_plugins():
            report.errors.append(error)
    ctx.report = report
    for spec in list(_REGISTRY.values()):
        if spec.plugin and not ctx.options.plugins:
            continue
        try:
            result = spec.func(path, ctx)
            for section in _normalize_result(spec.name, result):
                if section.items or section.error:
                    report.add(section)
        except Exception as exc:
            report.errors.append(f"{spec.name}: {exc}")
            report.add(
                Section(
                    name=f"{spec.name} (error)",
                    items=[Item("Extractor error", f"{type(exc).__name__}: {exc}", "warning")],
                    source=spec.name,
                    error=str(exc),
                )
            )
