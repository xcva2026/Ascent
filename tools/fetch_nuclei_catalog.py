"""Generate the console/exposure catalogue.

Three sources, all of them evidence-bearing:

* **nuclei** (projectdiscovery/nuclei-templates, http/**) - a static path plus
  literal markers, an optional Python-compatible regex, or the tech-detect family;
* **Wappalyzer** (enthec/webappanalyzer) - technology fingerprints: a body regex
  or a header/value regex, each row probing "/" and served from the cache;
* **WhatWeb** (urbanadventurer/WhatWeb) - one body pattern per plugin.

    python tools/fetch_nuclei_catalog.py --limit 20000

The output is data, not judgement: a row says "this path answered with these
markers". A 200 on its own never counts, which keeps the generated half honest.
"""

from __future__ import annotations

import argparse
import io
import json
import pathlib
import re
import string
import sys
import tarfile
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache"
TARGET = ROOT / "lowhunt" / "exposure_catalog_nuclei.py"

NUCLEI_URL = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main"
WAPPALYZER_URL = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src/technologies/%s.json"
WHATWEB_URL = "https://codeload.github.com/urbanadventurer/WhatWeb/tar.gz/refs/heads/master"

_DATA_WORDS = (
    b"password", b"passwd", b"secret", b"token", b"apikey", b"api_key",
    b"private", b"credential", b"auth_", b"key=",
)

#: Structural HTML tokens. A pattern built only from these matches every page
#: on the internet, which makes it noise rather than evidence - a real site test
#: found 51 such rows firing on one plain Apache page.
_STRUCTURAL = (
    "<html", "<!doctype", "<head", "<body", "<div", "<span", "<a ", "<p>", "<br",
    "<link", "<meta", "<script", "<title", "<form", "<input", "<img", "<table",
    "class=", "href=", "src=", "alt=", "id=", "style=", "type=", "rel=", "name=",
    "title=", "<!--", "<a href", "<img", "width=", "height=", "content=",
    "border=", "size=", "html>", "</",
)


def _runs(pattern: str) -> list[str]:
    """Literal fragments of a regex, in order."""
    return [run.strip() for run in re.split(r"[.^$*+?{}\[\]\\|()]", pattern) if run.strip()]


_GENERIC_MARKERS = {
    "server", "service", "node", "html", "body", "title", "index", "admin",
    "login", "logon", "error", "default", "manager", "console", "dashboard",
    "password", "user", "users", "test", "welcome", "home", "page", "site",
    "content", "style", "script", "text", "http", "https", "status", "version",
    "image", "file", "files", "data", "value", "submit", "search", "result",
    "install", "installer", "scanner", "machine", "powered", "loading", "welcome",
    "insecure", "notice", "warning", "legend", "logout", "signin", "account",
}


#: Markup words that survive structural stripping. Without these, "<form action="
#: leaves "action" as a residual and the row is accepted - which is exactly how
#: twelve nonsense rows (sony-projector, puridiom, kerio...) reached a real site.
_MARKUP_WORDS = {
    "form", "meta", "script", "link", "div", "span", "input", "html", "body",
    "head", "title", "style", "table", "iframe", "img", "button", "select",
    "action", "http", "equiv", "class", "name", "type", "href", "src", "content",
    "charset", "text", "language", "javascript", "viewport", "width", "height",
    "value", "rel", "target", "method",
}

_GENERIC_MARKERS = _GENERIC_MARKERS | _MARKUP_WORDS


def _residual(pattern: str) -> list[str]:
    """Literal fragments left after structural markup and generic words go."""
    low = pattern.lower()
    for token in _STRUCTURAL:
        low = low.replace(token, " ")
    #: a run may carry the "=" that ended the attribute ("action="); strip it
    #: before consulting the vocabulary, or every attribute name looks unique
    return [run for run in _runs(low)
            if len(run) >= 5
            and run not in _GENERIC_MARKERS
            and run.rstrip("=") not in _GENERIC_MARKERS]


def specific_pattern(pattern: str) -> bool:
    """Every alternative has to be specific: "A | <a href=" is only as good as
    its weakest branch, and the weak branch is what fires on a plain page."""
    """Does this regex carry a literal that identifies something?

    "<div id=" and "v=([\"]+)" match every page; "grafana" or
    "generator content=\"WordPress" do not. A real site test found 51 rows
    firing on one plain Apache page, every one of them structural.
    """
    for branch in pattern.split("|"):
        if not _branch_specific(branch):
            return False
    return True


def _branch_specific(branch: str) -> bool:
    """Markup-shaped branches need a product word; content evidence stands alone.

    This is the same rule the loader applies (exposure_types.names_a_product):
    "<meta http-equiv=" is all vocabulary and matches every page, while
    "root:.*:0:0:" is a passwd file and "grafana" names a product.
    """
    low = branch.lower()
    tokens = [token for token in re.split(r"[^a-z0-9]+", low) if token]
    specific = any(len(token) >= 3 and token not in _GENERIC_MARKERS
                   for token in tokens)
    if "<" not in low:
        return True          # content evidence, not markup
    return specific


def specific_markers(markers) -> bool:
    """At least one marker must be a word that identifies a product."""
    for marker in markers:
        text = marker.decode("utf-8", "replace").strip().lower()
        if len(text) < 6 or text in _GENERIC_MARKERS:
            continue
        if any(token in text for token in _STRUCTURAL):
            continue
        return True
    return False


_GENERIC_WORDS = {
    "login", "logon", "admin", "index", "error", "welcome", "home", "test",
    "user", "users", "password", "submit", "search", "dashboard", "console",
    "manager", "default", "html", "body", "title", "script", "div", "form",
}


def _fetch(url: str, cache_name: str, minimum: int = 1) -> bytes:
    path = CACHE / cache_name
    if path.exists() and path.stat().st_size >= minimum:
        return path.read_bytes()
    CACHE.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=300) as response:  # noqa: S310
        blob = response.read()
    path.write_bytes(blob)
    return blob


def flatten(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(flatten(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(flatten(item))
        return out
    return []


def specific_path(path: str) -> bool:
    if "?" in path:
        return True
    segments = [part for part in path.split("/") if part]
    return len(segments) >= 2 or (len(segments) == 1 and len(segments[0]) >= 12)


def grade(template_severity: str, markers: tuple[bytes, ...]) -> tuple[str, str]:
    blob = b" ".join(markers).lower()
    data_bearing = any(word in blob for word in _DATA_WORDS)
    if template_severity in ("CRITICAL", "HIGH"):
        return ("MEDIUM" if data_bearing else "LOW"), "template-capped"
    if template_severity == "MEDIUM":
        return "LOW", "template-capped"
    return "INFO", "template"


def usable_regex(pattern: str) -> bool:
    if not (4 <= len(pattern) <= 500):
        return False
    try:
        re.compile(pattern.encode("utf-8"), re.I | re.S | re.M)
    except (re.error, UnicodeEncodeError):
        return False
    return True


# -- nuclei ---------------------------------------------------------------- #

def nuclei_rows(limit: int) -> list[tuple]:
    seen: set[tuple] = set()
    out: list[tuple] = []
    blob = _fetch(NUCLEI_URL, "nuclei-templates.tar.gz", minimum=1_000_000)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for member in tar.getmembers():
            if not member.isfile() or "/http/" not in member.name \
                    or not member.name.endswith((".yaml", ".yml")):
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            try:
                data = yaml.safe_load(handle.read())
            except Exception:  # noqa: S110 - a broken template is not our problem
                continue
            if not isinstance(data, dict):
                continue
            requests = data.get("requests") or data.get("http") or []
            if not isinstance(requests, list) or not requests:
                continue
            paths: list[str] = []
            words: list[str] = []
            patterns: list[str] = []
            for request in requests:
                if not isinstance(request, dict):
                    continue
                for candidate in flatten(request.get("path")):
                    cleaned = (str(candidate)
                               .replace("{{BaseURL}}", "")
                               .replace("{{RootURL}}", "").strip())
                    if cleaned.startswith("/") and "{{" not in cleaned and "}}" not in cleaned:
                        paths.append(cleaned)
                for matcher in request.get("matchers") or []:
                    if not isinstance(matcher, dict):
                        continue
                    kind = matcher.get("type")
                    if kind in (None, "word"):
                        for word in flatten(matcher.get("words")):
                            if isinstance(word, str) and 3 <= len(word) <= 80 \
                                    and not word.startswith("{{"):
                                words.append(word)
                    elif kind == "regex":
                        for pattern in flatten(matcher.get("regex")):
                            if isinstance(pattern, str) and usable_regex(pattern):
                                patterns.append(pattern)
            if not paths or not (words or patterns):
                continue
            words = list(dict.fromkeys(words))[:2]
            patterns = [pat for pat in dict.fromkeys(patterns) if specific_pattern(pat)][:1]
            if words and not specific_markers(tuple(w.encode() for w in words)):
                words = []
            if not (words or patterns):
                continue
            patterns = list(dict.fromkeys(patterns))[:1]
            single = len(words) == 1 and not patterns
            if single and (len(words[0]) < 6 or words[0].lower() in _GENERIC_WORDS):
                continue
            severity = str(data.get("info", {}).get("severity") or "info").upper()
            product = str(data.get("id") or member.name.split("/")[-1].rsplit(".", 1)[0])[:64]
            technology = "/technologies/" in member.name
            markers = tuple(word.encode("utf-8") for word in words)
            compiled = tuple(pattern.encode("utf-8") for pattern in patterns)
            for path in paths:
                if single and not specific_path(path):
                    continue
                key = (path, markers, compiled)
                if key in seen:
                    continue
                seen.add(key)
                level, source = grade(severity, markers or compiled)
                if single or (not markers and compiled):
                    level = "INFO"
                    source = "template-regex" if compiled else "template-single-marker"
                if technology:
                    level, source = "INFO", "tech-detect"
                signal = ("data" if any(word in b" ".join(markers).lower()
                                        for word in _DATA_WORDS) else "marker")
                out.append((product, path, markers, level, source, signal, compiled,
                            technology, ()))
                if len(out) >= limit:
                    return out
    return out


# -- fingerprint sets ------------------------------------------------------ #

def wappalyzer_rows() -> list[tuple]:
    """Technology fingerprints: a body regex or a (header, value regex) pair."""
    techs: dict = {}
    for letter in list(string.ascii_lowercase) + ["_"]:
        try:
            techs.update(json.loads(_fetch(WAPPALYZER_URL % letter, "wapp_%s.json" % letter)))
        except Exception:  # noqa: S110 - a missing letter file is not fatal
            continue
    out: list[tuple] = []
    seen: set[tuple] = set()
    for name, spec in techs.items():
        if not isinstance(spec, dict):
            continue
        body = [p for p in (spec.get("html") or [])
                if isinstance(p, str) and usable_regex(p) and specific_pattern(p)]
        headers = []
        for header_name, pattern in (spec.get("headers") or {}).items():
            if isinstance(pattern, str) and usable_regex(pattern):
                headers.append((header_name.upper().encode("utf-8"),
                                pattern.encode("utf-8")))
        # Cookies answer in Set-Cookie, which is a header like any other: a row
        # per (cookie name, value pattern) costs no extra request and is real
        # evidence, not a guess.
        for cookie_name, cookie_pattern in (spec.get("cookies") or {}).items():
            if not isinstance(cookie_pattern, str) or not (2 <= len(cookie_pattern) <= 120):
                continue
            pattern = "(?i)(^|;\\s*)" + re.escape(str(cookie_name)) + "=" + cookie_pattern
            if usable_regex(pattern):
                headers.append((b"SET-COOKIE", pattern.encode("utf-8")))
        # meta tags are body evidence: <meta name="generator" content="WordPress">
        for meta_name, meta_value in (spec.get("meta") or {}).items():
            if not isinstance(meta_value, str) or not (2 <= len(meta_value) <= 120):
                continue
            pattern = ("(?i)<meta[^>]+(?:name|property)=[\"']?" + re.escape(str(meta_name))
                       + "[\"']?[^>]*content=[\"'][^\"']*" + meta_value)
            if usable_regex(pattern):
                body.append(pattern)
        if not body and not headers:
            continue
        product = str(name)[:64]
        # One row per distinct signature: each body pattern and each (header,
        # value) pair is separate evidence, not a duplicate of the first one.
        for pattern in dict.fromkeys(body):
            key = (pattern, "")
            if key in seen:
                continue
            seen.add(key)
            out.append((product, "/", (), "INFO", "tech-detect", "marker",
                        (pattern.encode("utf-8"),), True, ()))
        for header_pair in dict.fromkeys(headers):
            key = ("", header_pair[0], header_pair[1])
            if key in seen:
                continue
            seen.add(key)
            out.append((product, "/", (), "INFO", "tech-detect", "marker",
                        (), True, (header_pair,)))
    return out


def whatweb_rows() -> list[tuple]:
    """One body pattern per WhatWeb plugin."""
    blob = _fetch(WHATWEB_URL, "whatweb.tar.gz", minimum=1_000_000)
    out: list[tuple] = []
    seen: set[bytes] = set()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
        for member in tar.getmembers():
            if "/plugins/" not in member.name or not member.name.endswith(".rb"):
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            text = handle.read().decode("utf-8", "replace")
            found = re.findall(r":(?:text|string)\s*=>\s*['\"](.{4,120}?)['\"]", text)
            found += re.findall(r":regexp\s*=>\s*/(.{4,120}?)/", text)
            usable = [p for p in found
                      if "{" not in p and "}" not in p and "\\" not in p
                      and usable_regex(p) and specific_pattern(p)]
            if not usable:
                continue
            product = member.name.split("/")[-1][:-3][:64]
            for pattern in dict.fromkeys(usable[:3]):
                encoded = pattern.encode("utf-8")
                if encoded in seen:
                    continue
                seen.add(encoded)
                out.append((product, "/", (), "INFO", "tech-detect", "marker",
                            (encoded,), True, ()))
    return out


# -- writer ---------------------------------------------------------------- #

def chunk_bytes(value: bytes, budget: int = 78) -> list[str]:
    pieces: list[str] = []
    start = 0
    while start < len(value):
        end = start + 1
        while end <= len(value) and len(repr(value[start:end])) <= budget:
            end += 1
        pieces.append(repr(value[start:end - 1]))
        start = end - 1
    return pieces or [repr(value)]


def chunk_text(value: str, budget: int = 60) -> list[str]:
    if len(value) <= budget:
        return [repr(value)]
    return [repr(value[i:i + budget]) for i in range(0, len(value), budget)]


def as_one_expression(pieces: list[str], indent: int = 12) -> str:
    if len(pieces) == 1:
        return pieces[0]
    separator = "\n" + " " * indent
    return "(" + separator.join(pieces) + ")"


def emit(entries, target: pathlib.Path) -> None:
    lines = [
        '"""Rows imported from nuclei-templates, Wappalyzer and WhatWeb.',
        "",
        "Generated by tools/fetch_nuclei_catalog.py - do not edit by hand.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from lowhunt.exposure_types import Console",
        "",
        "NUCLEI_CONSOLES: tuple[Console, ...] = (",
    ]
    kept = [e for e in entries if e[2] or e[6] or e[8]]
    dropped = len(entries) - len(kept)
    if dropped:
        print("%d rows dropped for having no evidence" % dropped)
    entries = kept
    for index, entry in enumerate(entries, 1):
        (product, path, markers, level, source, signal, patterns,
         technology, headers) = entry
        lines.append("    Console(")
        lines.append('        "LH-NUC-%04d",' % index)
        lines.append("        " + as_one_expression(chunk_text(product)) + ",")
        lines.append("        " + as_one_expression(chunk_text(path)) + ",")
        lines.append("        (")
        for marker in markers:
            lines.append("            " + as_one_expression(chunk_bytes(marker), 16) + ",")
        lines.append("        ),")
        lines.append('        "%s",' % level)
        lines.append('        "%s",' % ("nuclei" if source.startswith("template") else "fingerprint"))
        lines.append('        "%s",' % source)
        lines.append('        "%s",' % signal)
        if patterns or technology or headers:
            lines.append("        (")
            for pattern in patterns:
                lines.append("            " + as_one_expression(chunk_bytes(pattern), 16) + ",")
            lines.append("        ),")
        if technology or headers:
            lines.append("        True,")
        if headers:
            lines.append("        (")
            for name, pattern in headers:
                lines.append("            (")
                lines.append("                " + as_one_expression(chunk_bytes(name), 20) + ",")
                lines.append("                " + as_one_expression(chunk_bytes(pattern), 20) + ",")
                lines.append("            ),")
            lines.append("        ),")
        lines.append("    ),")
    lines.append(")")
    lines.append("")
    target.write_text("\n".join(lines), encoding="utf-8")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=20000)
    parser.add_argument("--source", default="all",
                        choices=["all", "nuclei", "fingerprint"])
    args = parser.parse_args(argv)

    entries: list[tuple] = []
    if args.source in ("all", "nuclei"):
        entries.extend(nuclei_rows(args.limit))
    if args.source in ("all", "fingerprint"):
        entries.extend(wappalyzer_rows())
        entries.extend(whatweb_rows())

    emit(entries, TARGET)
    print("%d rows -> %s" % (len(entries), TARGET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
