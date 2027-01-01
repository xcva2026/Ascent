"""Shape checks for the knowledge base.

Why hand-written instead of jsonschema: the project ships no dependency it does
not have to, and these checks are about *this* data - a payload row without an
expect kind is useless, a CVE row without a version range cannot be matched, a
WAF rule with no matcher fires on everything. A generic schema cannot say that.

The validator returns a list of problems rather than raising: "lowhunt kb verify"
prints them all, because fixing one at a time is how a data set rots.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
from typing import Any, Callable

__all__ = ["REQUIRED", "PAYLOAD_FAMILIES", "WORDLISTS", "validate_tree", "validate_file"]

#: Files a usable knowledge base must have. Dicts and payloads are checked
#: separately because they are many small files, not one structure.
REQUIRED = (
    "MANIFEST.json",
    "tech.json",
    "waf.json",
    "errors.json",
    "cve.json",
    "cpe-index.json",
    "kev.json",
    "priority.json",
)

#: Payload families the injection checks ask for.
PAYLOAD_FAMILIES = (
    "sqli", "nosql", "xss", "ssti", "lfi", "cmdi", "ssrf", "xxe",
    "crlf", "redirect", "ldap", "xpath", "hpp", "mass", "deser", "jwt",
)

#: Wordlists the enumerators ask for.
WORDLISTS = ("dirs-common", "dirs-names", "subdomains", "params")


def _sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load(path: pathlib.Path) -> tuple[Any, str]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle), ""
    except FileNotFoundError:
        return None, "missing"
    except (OSError, ValueError) as exc:
        return None, "unreadable: " + str(exc)


def _check_tech(value: Any) -> list[str]:
    if not isinstance(value, list):
        return ["tech.json must be a list"]
    problems: list[str] = []
    for index, row in enumerate(value[:2000]):
        if not isinstance(row, dict):
            problems.append("tech[" + str(index) + "] is not an object")
            continue
        if not row.get("name"):
            problems.append("tech[" + str(index) + "] has no name")
        words = row.get("words")
        if not isinstance(words, list) or not words:
            problems.append("tech[" + str(row.get("name", "?")) + "] has no matcher words")
    return problems[:20]


def _check_waf(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["waf.json must be an object keyed by product name"]
    problems: list[str] = []
    for name, row in value.items():
        if not isinstance(row, dict):
            problems.append("waf[" + name + "] is not an object")
            continue
        rules = row.get("rules") or {}
        if not any(rules.get(k) for k in ("headers", "cookies", "body", "status")):
            problems.append("waf[" + name + "] has no matcher")
    return problems[:20]


def _check_errors(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["errors.json must be an object"]
    problems: list[str] = []
    sql = value.get("sql")
    if not isinstance(sql, dict) or not sql:
        problems.append("errors.sql must be a non-empty object of DBMS -> patterns")
    else:
        for dbms, patterns in sql.items():
            if not isinstance(patterns, list) or not patterns:
                problems.append("errors.sql." + str(dbms) + " has no patterns")
    return problems[:20]


def _check_cve(value: Any) -> list[str]:
    """cve.json is CVE id -> metadata. The product index lives in cpe-index."""
    if not isinstance(value, dict):
        return ["cve.json must be an object keyed by CVE id"]
    problems: list[str] = []
    for cve_id, row in list(value.items())[:5000]:
        if not str(cve_id).upper().startswith("CVE-"):
            problems.append("cve.json key is not a CVE id: " + str(cve_id))
            continue
        if not isinstance(row, dict):
            problems.append("cve[" + str(cve_id) + "] is not an object")
            continue
        if not row.get("severity"):
            problems.append("cve[" + str(cve_id) + "] has no severity")
    return problems[:20]


def _check_cpe_index(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["cpe-index.json must be an object keyed by vendor:product"]
    problems: list[str] = []
    for product, rows in list(value.items())[:5000]:
        if not isinstance(rows, list):
            problems.append("cpe-index[" + product + "] is not a list")
            continue
        for row in rows[:50]:
            if not isinstance(row, dict) or not row.get("cve"):
                problems.append("cpe-index[" + product + "] has a row without a cve")
    return problems[:20]


def _check_kev(value: Any) -> list[str]:
    if not isinstance(value, list):
        return ["kev.json must be a list"]
    problems: list[str] = []
    for index, row in enumerate(value[:5000]):
        if not isinstance(row, dict):
            problems.append("kev[" + str(index) + "] is not an object")
        elif not row.get("cve"):
            problems.append("kev[" + str(index) + "] has no cve id")
    return problems[:20]


def _check_priority(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["priority.json must be an object"]
    items = value.get("items")
    if not isinstance(items, list):
        return ["priority.items must be a list"]
    problems: list[str] = []
    for row in items[:5000]:
        if not isinstance(row, dict):
            problems.append("priority.items has a non-object row")
            continue
        if not row.get("cve"):
            problems.append("priority row without a cve id")
        if not row.get("template"):
            problems.append("priority " + str(row.get("cve", "?")) + " has no source template")
    return problems[:20]


def _check_logins(value: Any) -> list[str]:
    if not isinstance(value, list):
        return ["logins.json must be a list"]
    problems: list[str] = []
    for index, row in enumerate(value[:2000]):
        if not isinstance(row, dict):
            problems.append("logins[" + str(index) + "] is not an object")
        elif not (row.get("users") or row.get("passes")):
            problems.append("logins[" + str(index) + "] has neither users nor passes")
    return problems[:20]


def _check_takeover(value: Any) -> list[str]:
    if not isinstance(value, dict):
        return ["takeover.json must be an object of suffix -> provider"]
    bad = [k for k, v in value.items() if not isinstance(v, str) or not v]
    return ["takeover[" + k + "] has no provider name" for k in bad[:20]]


#: file stem -> its checker
CHECKS: dict[str, Callable[[Any], list[str]]] = {
    "tech": _check_tech,
    "waf": _check_waf,
    "errors": _check_errors,
    "cve": _check_cve,
    "cpe-index": _check_cpe_index,
    "kev": _check_kev,
    "priority": _check_priority,
    "logins": _check_logins,
    "takeover": _check_takeover,
}


def validate_file(path: pathlib.Path) -> list[str]:
    """Problems with one JSON file, chosen by its stem."""
    stem = path.name[:-5] if path.name.endswith(".json") else path.name
    checker = CHECKS.get(stem)
    value, error = _load(path)
    if error:
        return [path.name + ": " + error]
    if checker is None:
        return []
    return [path.name + ": " + problem for problem in checker(value)]


def _check_payload_family(path: pathlib.Path) -> list[str]:
    rows, error = _load(path)
    if error:
        return [path.name + ": " + error]
    if not isinstance(rows, list):
        return [path.name + ": must be a list"]
    problems: list[str] = []
    for index, row in enumerate(rows[:2000]):
        if not isinstance(row, dict):
            problems.append(path.name + "[" + str(index) + "]: not an object")
            continue
        if not row.get("payload"):
            problems.append(path.name + "[" + str(index) + "]: no payload string")
        if not row.get("expect"):
            problems.append(path.name + "[" + str(index) + "]: no expect kind")
    return problems[:10]


def validate_tree(root: pathlib.Path) -> list[str]:
    """Every problem found under root, in a stable order."""
    problems: list[str] = []
    for name in REQUIRED:
        if not (root / name).is_file():
            problems.append("missing required file: " + name)
    for name, checker in CHECKS.items():
        path = root / (name + ".json")
        if path.is_file():
            problems.extend(validate_file(path))
    for name in PAYLOAD_FAMILIES:
        path = root / "payloads" / (name + ".json")
        if not path.is_file():
            problems.append("missing payload family: " + name)
        else:
            problems.extend(_check_payload_family(path))
    for name in WORDLISTS:
        path = root / "dicts" / (name + ".txt")
        if not path.is_file():
            problems.append("missing wordlist: " + name)
        else:
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    if not handle.readline().strip():
                        problems.append("empty wordlist: " + name)
            except OSError as exc:
                problems.append("wordlist " + name + ": " + str(exc))
    problems.extend(_check_manifest(root))
    return problems


def _check_manifest(root: pathlib.Path) -> list[str]:
    """Every file the manifest lists must still hash to the recorded value."""
    path = root / "MANIFEST.json"
    if not path.is_file():
        return []
    data, error = _load(path)
    if error or not isinstance(data, dict):
        return ["MANIFEST.json: " + (error or "not an object")]
    problems: list[str] = []
    for name, row in (data.get("files") or {}).items():
        target = root / name
        if not target.is_file():
            problems.append("manifest lists a missing file: " + name)
            continue
        recorded = (row or {}).get("sha256")
        if recorded and _sha256(target) != recorded:
            problems.append("sha256 drift: " + name)
    return problems[:20]
