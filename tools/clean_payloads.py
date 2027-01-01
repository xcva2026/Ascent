"""Turn the raw payload corpus into rows a check can actually send.

The corpus is extracted from PayloadsAllTheThings markdown (MIT). Extraction is
lossy in one direction only: it keeps too much. A fenced block in that project
holds payloads *and* the PHP, Python or Ruby that consumes them, plus headings
and prose. Sending a line of PHP as a payload wastes a request and, worse,
teaches nothing when it comes back 500.

The filter is **positive**, not negative. Instead of enumerating every way a
line can look like code, each family declares substrings a real payload has and
a line must contain at least one of them:

    sqli   a quote, a comment, union/select, or a delay
    nosql  a Mongo operator
    ssti   a template delimiter
    lfi    a traversal sequence or a stream wrapper

Negative rules run afterwards and catch the residue.

    python tools/clean_payloads.py --in payload-sqli.txt --family sqli
"""

from __future__ import annotations

import argparse
import io
import json
import pathlib
import re
import sys

__all__ = ["CLEANERS", "SHAPES", "clean_lines", "classify", "rows_for"]

#: Characters that make a line a probe rather than a sentence.
_META = set(chr(34) + chr(39) + "<>(){}[];|&$" + chr(96) + chr(92) + "%/")

#: Shell transcript openers.
_SHELL_OPEN = ("$ ", "$(", "#!", ">>> ", "... ")

#: Code markers, compared lowercase. A payload rarely contains these.
CODE_MARKERS = (
    "<?php", "<?=", "?>", "$_get", "$_post", "$_request", "$stmt", "$pdo",
    "$sql", "$conn", "$result", "->", ".each", " do |", "def ", "class ",
    "import ", "print(", "#include", "function(", "=>", "var ", "let ",
    "const ", "public ", "private ", "static ", "#!", "str_replace",
    "preg_replace", "match.group", "retval", "whereis", "mysql -u", "sqlmap",
    "python ", "bash ", "curl ", "wget ", "chmod ", "nc -", "echo $",
    "charset", "each do", "return ", "new ",
)

#: Prose markers: an English sentence that happens to sit in a code fence.
PROSE_MARKERS = (
    " for example", " note:", " see ", " the ", " this ", " that ",
    " is ", " are ", " you ", " we ", " they ", " will ", " can ",
    "when ", "where ", "which ", "using ", " use ",
)

#: Per-family expect classification (first element is the default).
CLEANERS = {
    "sqli": ("error", "boolean", "time"),
    "nosql": ("boolean", "error", "time"),
    "xss": ("reflect", "exec"),
    "ssti": ("eval", "error"),
    "lfi": ("file", "error"),
    "cmdi": ("echo", "time"),
    "ssrf": ("callback", "reflect"),
    "xxe": ("file", "callback", "error"),
    "crlf": ("header",),
    "redirect": ("redirect",),
    "ldap": ("boolean", "error"),
    "xpath": ("boolean", "error"),
    "hpp": ("boolean", "reflect"),
    "mass": ("reflect", "persist"),
    "deser": ("error", "callback"),
    "jwt": ("accept", "error"),
}

#: The shape a real payload of each family has. Substrings, not regexes: a
#: literal test cannot be mis-escaped, and every entry here is a fact about the
#: syntax rather than a guess about the corpus.
SHAPES = {
    "sqli": ("'", chr(34), "--", "/*", "union", "select", " or ", " and ",
             "sleep(", "waitfor", "benchmark(", "1=1", "0x"),
    "nosql": ("$ne", "$gt", "$gte", "$lt", "$lte", "$regex", "$where", "$exists",
              "$in", "$nin", "$or", "$and", "$not", "[$"),
    "xss": ("<", "javascript:", "onerror", "onload", "onclick", "onmouse",
            "alert(", "prompt(", "confirm(", "srcdoc"),
    "ssti": ("{{", "{%", "${", "#{", "<%"),
    "lfi": ("../", "..\\", "%2e%2e", "%252e", "/etc/", "win.ini", "boot.ini",
            "/proc/", "php://", "file://", "data://", "expect://", "phar://", "zip://"),
    "cmdi": (";", "|", "&&", "$(", chr(96), "%0a", "%0d"),
    "ssrf": ("http://", "https://", "//", "file://", "gopher://", "dict://",
             "ftp://", "127.0.0.1", "169.254.", "[::1]", "0x7f"),
    "xxe": ("<!entity", "<!doctype", "system", "public", "file://", "php://", "%dtd"),
    "crlf": ("%0d", "%0a", "\\r", "\\n", "%e5%98%8a", "%e5%98%8d"),
    "redirect": ("//", "http://", "https://", "\\", "%2f%2f", "@"),
    "ldap": ("*)(", "*(", ")(", "uid=", "|("),
    "xpath": (" or ", " and ", "]", "))", "count("),
    "hpp": ("&", "[", "]", "="),
    "mass": ("=", "."),
    "deser": ("o:", "ro:", "a:", "java.", "__reduce__", "__class__", "pickle",
              "ysoserial", "aced0005", "rce"),
    "jwt": ("eyj", "alg", "none", "hs256", "rs256", "\\u0000"),
}

_BOOLEAN = re.compile(r"(\\bor\\b|\\band\\b).{0,14}(1\\s*=\\s*1|true)", re.I)
_TIMING = re.compile(r"(sleep|delay|benchmark|pg_sleep|dbms_lock|waitfor)", re.I)


def _matches_shape(family: str, line: str) -> bool:
    """True when the line contains something a payload of this family has."""
    needles = SHAPES.get(family)
    if not needles:
        return True
    lowered = line.lower()
    return any(needle in lowered for needle in needles)


def _looks_like_code(line: str) -> bool:
    """True when the line is source code, a shell transcript, or tooling output."""
    if line.startswith(_SHELL_OPEN):
        return True
    if line.strip() in ("end", "return", "else", "fi", "done"):
        return True
    lowered = line.lower()
    for marker in CODE_MARKERS:
        if marker in lowered:
            return True
    return False


def _looks_like_prose(line: str) -> bool:
    """True when the line reads as a sentence rather than a probe."""
    if not line or " " not in line:
        return False
    lowered = " " + line.lower() + " "
    if not any(marker in lowered for marker in PROSE_MARKERS):
        return False
    return not any(char in line for char in _META)


def classify(family: str, payload: str) -> str:
    """The expect kind for one payload, from its family and its shape."""
    kinds = CLEANERS.get(family, ("match",))
    if family in ("sqli", "nosql"):
        if _TIMING.search(payload):
            return "time"
        if _BOOLEAN.search(payload):
            return "boolean"
        return "error"
    if family == "ssti":
        return "eval" if re.search(r"(7\\s*\\*\\s*7|1337|49|config|self)", payload) else "error"
    if family == "xss":
        return "exec" if re.search(r"(alert|onerror|onload|prompt|confirm)", payload, re.I) else "reflect"
    if family == "lfi":
        return "file" if re.search(r"(etc/passwd|win\\.ini|boot\\.ini|/proc/)", payload, re.I) else "error"
    if family == "cmdi":
        return "time" if _TIMING.search(payload) else "echo"
    return kinds[0]


def clean_lines(lines, family: str, *, limit: int = 400) -> list[dict]:
    """Filter, classify and de-duplicate the raw lines of one family."""
    seen: set[str] = set()
    out: list[dict] = []
    for raw in lines:
        line = (raw or "").strip()
        if not line or len(line) < 3 or len(line) > 200:
            continue
        if line in seen:
            continue
        if not _matches_shape(family, line):
            continue
        if _looks_like_code(line) or _looks_like_prose(line):
            continue
        if family not in ("ssrf", "redirect", "xss") and "http://" in line.lower():
            continue
        seen.add(line)
        out.append({
            "payload": line,
            "expect": classify(family, line),
            "tags": [],
            "weight": 5,
            "source": "payloadsallthethings",
        })
        if len(out) >= limit:
            break
    return out


def rows_for(path: pathlib.Path, family: str, *, limit: int = 400) -> list[dict]:
    """Read a raw .txt extraction and return clean payload rows."""
    try:
        with io.open(path, encoding="utf-8", errors="replace") as handle:
            return clean_lines(handle.read().splitlines(), family, limit=limit)
    except OSError:
        return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="clean one extracted payload file")
    parser.add_argument("--in", dest="source", required=True)
    parser.add_argument("--family", required=True, choices=sorted(CLEANERS))
    parser.add_argument("--limit", type=int, default=400)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    rows = rows_for(pathlib.Path(args.source), args.family, limit=args.limit)
    if args.json:
        json.dump(rows, sys.stdout, ensure_ascii=False, indent=1)
    else:
        counts: dict[str, int] = {}
        for row in rows:
            counts[row["expect"]] = counts.get(row["expect"], 0) + 1
        print(args.family + ": " + str(len(rows)) + " rows " + json.dumps(counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
