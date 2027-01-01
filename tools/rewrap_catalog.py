"""Re-emit a catalogue module in a lint-clean layout, byte-identical data.

Generated data files are one entry per line by default, which is unreadable at
120 columns and unmaintainable when a path contains a 1000-character SQL
payload. This rewrapper keeps the data exactly as-is and only changes how it is
laid out: long arguments become adjacent literals, one per line.
"""

from __future__ import annotations

import importlib
import pathlib
import sys


def lit_chunks(payload, width: int = 40) -> list[str]:
    """Split one value into a list of adjacent, individually valid literals."""
    if isinstance(payload, (bytes, bytearray)):
        raw = bytes(payload)
        parts = [raw[i:i + width] for i in range(0, len(raw), width)] or [b""]
    elif isinstance(payload, str):
        parts = [payload[i:i + width] for i in range(0, len(payload), width)] or [""]
    else:
        return [repr(payload)]
    out = [repr(part) for part in parts]
    # escaping can expand a chunk; split again until every literal fits
    while any(len(piece) > 96 for piece in out):
        rebuilt: list[str] = []
        for part, piece in zip(parts, out):
            if len(piece) <= 96:
                rebuilt.append(piece)
                continue
            half = max(1, len(part) // 2)
            head, tail = part[:half], part[half:]
            rebuilt.extend([repr(head), repr(tail)])
        out = rebuilt
        if len(out) > 400:          # safety valve, never hit in practice
            break
    return out


def emit_row(ctor: str, args, indent: str = "    ") -> list[str]:
    """One Console(...) call, inline if it fits, otherwise one argument a line."""
    inline = indent + ctor + "(" + ", ".join(repr(a) if not isinstance(a, tuple)
                                              else _inline_tuple(a) for a in args) + "),"
    if len(inline) <= 100:
        return [inline]

    lines = [indent + ctor + "("]
    inner = indent + "    "
    for arg in args:
        if isinstance(arg, tuple):
            lines.append(inner + "(")
            for element in arg:
                chunks = lit_chunks(element)
                for chunk in chunks[:-1]:
                    lines.append(inner + "    " + chunk)
                lines.append(inner + "    " + chunks[-1] + ",")
            lines.append(inner + "),")
        else:
            chunks = lit_chunks(arg)
            for chunk in chunks[:-1]:
                lines.append(inner + chunk)
            lines.append(inner + chunks[-1] + ",")
    lines.append(indent + "),")
    return lines


def _inline_tuple(values) -> str:
    return "(" + ", ".join(repr(v) for v in values) + ")"


def rewrite(module_name: str, var: str, ctor: str, path: pathlib.Path,
            header: str) -> int:
    sys.path.insert(0, str(path.parent.parent))
    module = importlib.import_module(module_name)
    rows = list(getattr(module, var))

    body: list[str] = [header, "", "from __future__ import annotations", ""]
    if ctor == "Console":
        body.append("from lowhunt.exposure_types import Console")
        body.append("")
    body.append(var + ": tuple[" + ctor + ", ...] = (")
    for row in rows:
        body.extend(emit_row(ctor, tuple(row)))
    body.append(")")
    body.append("")
    path.write_text("\n".join(body), encoding="utf-8")
    return len(rows)


if __name__ == "__main__":
    root = pathlib.Path(__file__).resolve().parent.parent
    n1 = rewrite(
        "lowhunt.exposure_catalog_nuclei", "NUCLEI_CONSOLES", "Console",
        root / "lowhunt" / "exposure_catalog_nuclei.py",
        '"""Rows imported from projectdiscovery/nuclei-templates (http/**).\n\n'
        'Generated offline: single static path plus two literal word matchers.\n'
        'Product column keeps the template id as provenance.\n"""',
    )
    n2 = rewrite(
        "lowhunt.exposure_catalog", "CONSOLES", "Console",
        root / "lowhunt" / "exposure_catalog.py",
        '"""Catalogue of unauthenticated admin/debug consoles.\n\n'
        'One row per product: id, product, path, two content markers, severity.\n'
        'Markers are product-specific on purpose: a login page that merely says\n'
        '"login" is not evidence that Grafana is exposed.\n"""',
    )
    print("rewrote", n1, "nuclei rows and", n2, "handwritten rows")
