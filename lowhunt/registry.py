"""Check discovery and selection.

Discovery is import-driven: every module inside ``lowhunt.checks`` is imported
once, which fires the ``@register`` decorators. Adding a check therefore means
adding a file - no central list to forget to update.
"""

from __future__ import annotations

import importlib
import importlib.util
import os
import pathlib
import pkgutil
from typing import Iterable

from lowhunt.checks.base import BaseCheck, CheckMeta, all_metas, registry_snapshot
from lowhunt.config import ScanConfig
from lowhunt.models import Severity
from lowhunt.utils import LOG

_DISCOVERED = False


def discover(force: bool = False) -> list[CheckMeta]:
    """Import every check module; return the resulting metadata table."""
    global _DISCOVERED
    if _DISCOVERED and not force:
        return all_metas()
    from lowhunt import checks as checks_pkg

    for info in pkgutil.iter_modules(checks_pkg.__path__):
        name = f"{checks_pkg.__name__}.{info.name}"
        if info.name.startswith("_") or info.name == "base":
            continue
        try:
            importlib.import_module(name)
        except Exception as exc:  # a broken check must not kill the scan
            LOG.warning("failed to import check module %s: %s", name, exc)
    _load_plugins()
    _DISCOVERED = True
    metas = all_metas()
    LOG.debug("discovered %d checks", len(metas))
    return metas


def _load_plugins() -> None:
    """Import third-party check modules, in the two ways people actually ship them.

    * an installed distribution declares lowhunt.checks entry points;
    * or the operator points LOWHUNT_PLUGINS at module names / .py files
      (pathsep separated), which is what a checkout without packaging needs.

    A plugin that fails to import is logged and skipped: a scanner must not
    refuse to scan because somebody else has a typo. It also must not be silent,
    which is why the warning names the module and the reason.
    """
    for name in _entry_point_modules():
        _import_plugin(name, "entry point")
    for spec in (os.environ.get("LOWHUNT_PLUGINS") or "").split(os.pathsep):
        if spec.strip():
            _import_plugin(spec.strip(), "LOWHUNT_PLUGINS")


def _entry_point_modules() -> list[str]:
    try:
        from importlib import metadata
    except ImportError:                     # pragma: no cover - 3.7 and older
        return []
    try:
        points = metadata.entry_points()
        selected = (points.select(group="lowhunt.checks") if hasattr(points, "select")
                    else points.get("lowhunt.checks", []))
    except Exception as exc:                # pragma: no cover - broken metadata
        LOG.warning("could not read lowhunt.checks entry points: %s", exc)
        return []
    return [point.value for point in selected]


def _import_plugin(spec: str, source: str) -> None:
    try:
        if spec.endswith(".py") or os.sep in spec or (os.altsep and os.altsep in spec):
            path = pathlib.Path(spec)
            module_spec = importlib.util.spec_from_file_location(
                "lowhunt_plugin_" + path.stem, path)
            if module_spec is None or module_spec.loader is None:
                raise ImportError("not an importable file: %s" % path)
            module = importlib.util.module_from_spec(module_spec)
            module_spec.loader.exec_module(module)
        else:
            importlib.import_module(spec)
    except Exception as exc:
        LOG.warning("failed to load plugin %s (%s): %s", spec, source, exc)
        return
    LOG.debug("loaded plugin %s from %s", spec, source)


# --------------------------------------------------------------------------- #
# Selection
# --------------------------------------------------------------------------- #


def _matches_tags(meta: CheckMeta, tags: Iterable[str]) -> bool:
    wanted = {t.lower() for t in tags}
    if not wanted:
        return True
    have = {t.lower() for t in meta.tags}
    return bool(wanted & have)


def select(
    config: ScanConfig,
    *,
    check_ids: Iterable[str] | None = None,
) -> list[BaseCheck]:
    """Instantiate the checks enabled by ``config``.

    Selection order:
      1. ``check_ids`` (explicit ``--check``) short-circuits everything else;
      2. ``config.enable`` whitelist, if non-empty;
      3. otherwise all checks with ``meta.enabled``;
      4. minus ``config.disable``;
      5. filtered by ``min_severity`` (a check below the floor is skipped);
      6. filtered by ``config.tags``;
      7. aggressive checks require ``config.aggressive``.
    """
    discover()
    table = registry_snapshot()

    # Profiles filter on *evidence*, never on grade.
    #
    # A grade is a conclusion, and a conclusion cannot decide what to look at:
    # filtering the catalogue by severity meant that once the rows were capped
    # (a marker match is not proof of an auth bypass), "standard" silently lost
    # 516 of them. Rows carry their own signal instead - "data" when the markers
    # look like credentials, "marker" when they are product fingerprints - so a
    # profile can say "the loud half" and mean it.
    profile = (getattr(config, "profile", None) or "full").lower()
    if profile in ("quick", "standard"):
        def keep(cls) -> bool:
            if not cls.meta.id.startswith("LH-NUC-"):
                return True                      # hand-written checks always run
            if profile == "quick":
                return False
            return getattr(getattr(cls, "entry", None), "signal", "marker") == "data"
        table = {cid: cls for cid, cls in table.items() if keep(cls)}

    explicit = [c for c in (check_ids or []) if c]
    if explicit:
        missing = [c for c in explicit if c not in table]
        if missing:
            raise KeyError(f"unknown check id(s): {', '.join(missing)}")
        chosen = [table[c] for c in explicit]
    elif config.enable:
        wanted = [c.strip() for c in config.enable if c.strip()]
        missing = [c for c in wanted if c not in table]
        if missing:
            raise KeyError(f"unknown check id(s) in enable list: {', '.join(missing)}")
        chosen = [table[c] for c in wanted]
    else:
        chosen = [cls for cls in table.values() if cls.meta.enabled]

    disabled = {c.strip().lower() for c in config.disable if c.strip()}
    floor = config.min_severity_enum

    out: list[BaseCheck] = []
    for cls in chosen:
        meta = cls.meta
        if meta.id.lower() in disabled or any(t.lower() in disabled for t in meta.tags):
            continue
        if meta.severity.value < floor.value:
            continue
        if not _matches_tags(meta, config.tags):
            continue
        # The profile rule lives in one place, above: it filters the table by
        # evidence signal. Keeping a second, severity-based copy here is how the
        # two drifted apart - the table said "keep the data-bearing rows", this
        # loop silently dropped the ones that were graded Low.
        if meta.aggressive and not config.aggressive:
            LOG.debug("skipping aggressive check %s (use --aggressive)", meta.id)
            continue
        from lowhunt.safety import SafetyLevel, classify_check

        ceiling = SafetyLevel.parse(getattr(config, "safety_level", "dangerous"))
        level = classify_check(meta)
        if level > ceiling:
            LOG.debug("skipping check %s (safety %s > %s)", meta.id, level.label, ceiling.label)
            continue
        try:
            out.append(cls())
        except Exception as exc:  # pragma: no cover - defensive
            LOG.warning("could not instantiate %s: %s", meta.id, exc)

    # Cheapest first, and hand-written before generated: a scan that dies halfway
    # should at least have produced the free findings (headers, cookies) and every
    # judgement a human wrote. With 4k+ catalogue rows a single target can exhaust
    # its request budget inside the catalogue, which used to starve LH-FIL-001 and
    # friends - a silent hole in the report, not a slow scan.
    out.sort(key=lambda c: (c.meta.id.startswith("LH-NUC-"), c.meta.cost, c.meta.id))
    LOG.debug("selected %d checks", len(out))
    return out


def describe_checks() -> str:
    """Human-readable catalogue for ``lowhunt list-checks``."""
    metas = discover()
    if not metas:
        return "no checks discovered"
    width_name = max(len(m.name) for m in metas)
    lines = [f"{'ID':<16} {'SEV':<7} {'NAME':<{width_name}}  TAGS"]
    lines.append("-" * (16 + 7 + width_name + 30))
    for m in metas:
        flags = []
        if not m.enabled:
            flags.append("off")
        if m.aggressive:
            flags.append("aggressive")
        suffix = f" [{','.join(flags)}]" if flags else ""
        lines.append(
            f"{m.id:<16} {m.severity.label:<7} {m.name:<{width_name}}  {','.join(m.tags)}{suffix}"
        )
    lines.append("")
    lines.append(f"{len(metas)} checks registered")
    return "\n".join(lines)


def build_enabled_list(min_severity: Severity = Severity.INFO) -> list[str]:
    return [m.id for m in discover() if m.enabled and m.severity.value >= min_severity.value]


__all__ = ["build_enabled_list", "describe_checks", "discover", "select"]
