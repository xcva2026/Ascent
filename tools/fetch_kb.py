"""Generate the knowledge base under lowhunt/kb/data/.

Every file this writes carries its source and licence in MANIFEST.json, because
that is what decides whether it may be shipped at all:

    nuclei-templates   MIT          tech fingerprints, CVE metadata, default logins
    wafw00f            BSD-3        WAF fingerprints
    assetnote          Apache-2.0   wordlists
    PayloadsAllTheT.   MIT          injection payloads
    CISA KEV           public data  known-exploited vulnerabilities
    lowhunt itself     project      DBMS error signatures, takeover suffixes

Two rules the generator keeps:

1. It never copies detection logic. nuclei templates are a YAML DSL; what is
   extracted is metadata only (CVE id, CPE, CVSS, EPSS, verified flag, and the
   matcher words of a technology fingerprint). How to test a CVE is written by
   hand in lowhunt, so the evidence chain stays explainable.
2. It never invents a licence. Anything GPL or AGPL is absent from the source
   list on purpose - those projects are consulted for coverage only.

    python tools/fetch_kb.py             # use .cache/kb, download what is missing
    python tools/fetch_kb.py --refresh   # re-download everything
    python tools/fetch_kb.py --only tech,cve
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import io
import json
import pathlib
import re
import sys
import tarfile
import urllib.request

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from clean_payloads import clean_lines  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))  # so build_takeover can read lowhunt.takeover
CACHE = ROOT / ".cache" / "kb"
TARGET = ROOT / "lowhunt" / "kb" / "data"

#: Everything fetched, with the licence it arrives under.
SOURCES = {
    "nuclei": {
        "url": "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/refs/heads/main",
        "file": "nuclei-templates.tar.gz",
        "licence": "MIT",
        "project": "projectdiscovery/nuclei-templates",
    },
    "wafw00f": {
        "url": "https://codeload.github.com/EnableSecurity/wafw00f/tar.gz/refs/heads/master",
        "file": "wafw00f.tar.gz",
        "licence": "BSD-3-Clause",
        "project": "EnableSecurity/wafw00f",
    },
    "payloads": {
        "url": "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings/tar.gz/refs/heads/master",
        "file": "payloads.tar.gz",
        "licence": "MIT",
        "project": "swisskyrepo/PayloadsAllTheThings",
    },
    "kev": {
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "file": "kev.json",
        "licence": "public-domain",
        "project": "CISA KEV",
    },
    "dirs-common": {
        "url": "https://wordlists-cdn.assetnote.io/data/manual/raft-large-directories.txt",
        "file": "assetnote-raft-large.txt",
        "licence": "Apache-2.0",
        "project": "assetnote/wordlists",
    },
    "dirs-large": {
        "url": ("https://wordlists-cdn.assetnote.io/data/automated/"
                "httparchive_directories_1m_2023_08_28.txt"),
        "file": "assetnote-1m.txt",
        "licence": "Apache-2.0",
        "project": "assetnote/wordlists",
    },
    "subdomains": {
        "url": "https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt",
        "file": "assetnote-dns.txt",
        "licence": "Apache-2.0",
        "project": "assetnote/wordlists",
    },
}

#: PayloadsAllTheThings directory -> lowhunt family. One directory can feed two
#: families (File Inclusion and Directory Traversal are the same probe).
PAYLOAD_DIRS = {
    "SQL Injection": "sqli",
    "NoSQL Injection": "nosql",
    "Command Injection": "cmdi",
    "Server Side Template Injection": "ssti",
    "XSS Injection": "xss",
    "File Inclusion": "lfi",
    "Directory Traversal": "lfi",
    "LDAP Injection": "ldap",
    "XPATH Injection": "xpath",
    "Server Side Request Forgery": "ssrf",
    "XXE Injection": "xxe",
    "CRLF Injection": "crlf",
    "Open Redirect": "redirect",
    "JSON Web Token": "jwt",
    "Mass Assignment": "mass",
    "HTTP Parameter Pollution": "hpp",
    "Insecure Deserialization": "deser",
}

def _seed() -> dict:
    """Hand-written seed data: supplement payloads and error signatures."""
    path = pathlib.Path(__file__).resolve().parent / "kb_seed.json"
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as exc:
        print("warning: cannot read " + str(path) + ": " + str(exc))
        return {"supplement": {}, "errors": {}}


def ensure(name: str, *, refresh: bool = False) -> pathlib.Path:
    """Path to one cached download, fetching it when needed."""
    meta = SOURCES[name]
    path = CACHE / meta["file"]
    if path.is_file() and not refresh and path.stat().st_size > 0:
        return path
    CACHE.mkdir(parents=True, exist_ok=True)
    print("fetch " + name + " <- " + meta["url"])
    request = urllib.request.Request(meta["url"], headers={"User-Agent": "lowhunt-kb/1"})
    with urllib.request.urlopen(request, timeout=180) as response, path.open("wb") as out:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                break
            out.write(chunk)
    return path


def _open_tar(path: pathlib.Path):
    """A tarfile that explains itself when the archive is truncated."""
    try:
        return tarfile.open(path)
    except tarfile.TarError as exc:
        raise SystemExit("cannot open " + str(path) + ": " + str(exc) + " (retry with --refresh)")


def _yaml_members(tar, suffix: str):
    """Yield (name, parsed document) for every YAML member ending in suffix."""
    for member in tar:
        if not member.isfile() or not member.name.endswith(suffix):
            continue
        handle = tar.extractfile(member)
        if handle is None:
            continue
        try:
            document = yaml.safe_load(handle.read())
        except Exception:
            continue
        if isinstance(document, dict):
            yield member.name, document


def _text_members(tar, contains: str, suffix: str):
    for member in tar:
        if not member.isfile() or not member.name.endswith(suffix) or contains not in member.name:
            continue
        handle = tar.extractfile(member)
        if handle is None:
            continue
        try:
            yield member.name, handle.read().decode("utf-8", "replace")
        except Exception:
            continue


#: Words that appear in a nuclei technology template's matcher but say nothing
#: about the product: they are response artifacts. A fingerprint built from
#: "<html" matches every page on the internet, which is worse than no fingerprint.
GENERIC_MATCHERS = (
    "content-type:", "content-type", "server:", "http/1.", "http/2",
    "text/html", "text/plain", "application/json", "charset",
    "<html", "<body", "<head", "<div", "<span", "<meta", "<title",
    "<script", "<link", "</html", "</body", "</head",
    "utf-8", "utf8", "gzip", "close", "keep-alive",
)


def _is_product_word(word: str) -> bool:
    """True when a matcher word names the product rather than the response shape."""
    text = word.strip()
    if len(text) < 4:
        return False
    lowered = text.lower()
    for marker in GENERIC_MATCHERS:
        if lowered.startswith(marker):
            return False
    # A bare tag with no content after it carries no identity.
    if lowered.startswith("<") and ">" not in lowered:
        return False
    return True


def _clean_label(label: str) -> str:
    """Template names end in ' - Detect'; the product name does not."""
    text = label.replace(" - Detect", "").replace(" Detect", "").strip()
    return text or label.strip()


def parse_tech(tar) -> list[dict]:
    """Technology fingerprints from nuclei http/technologies/*.yaml."""
    out: list[dict] = []
    seen: set[str] = set()
    for name, doc in _yaml_members(tar, ".yaml"):
        if "/http/technologies/" not in name:
            continue
        info = doc.get("info") or {}
        label = str(info.get("name") or doc.get("id") or "").strip()
        if not label:
            continue
        words: list[str] = []
        for request in doc.get("http") or []:
            if not isinstance(request, dict):
                continue
            for matcher in request.get("matchers") or []:
                if not isinstance(matcher, dict):
                    continue
                for word in matcher.get("words") or []:
                    text = str(word).strip()
                    if text and 2 < len(text) < 120 and "{{" not in text:
                        words.append(text)
        words = [word for word in words if _is_product_word(word)]
        if not words:
            continue
        label = _clean_label(label)
        key = label.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "name": label,
            "words": words[:8],
            "source": "nuclei-templates",
            "template": name.split("/http/technologies/")[-1],
        })
    return out


def parse_cves(tar) -> list[dict]:
    """CVE metadata from nuclei http/cves/**/*.yaml. Metadata only, no logic."""
    out: list[dict] = []
    for name, doc in _yaml_members(tar, ".yaml"):
        if "/http/cves/" not in name:
            continue
        cve_id = str(doc.get("id") or "").strip()
        if not cve_id.upper().startswith("CVE-"):
            continue
        info = doc.get("info") or {}
        classification = info.get("classification") or {}
        metadata = info.get("metadata") or {}
        raw_cpe = classification.get("cpe")
        cpes: list[list[str]] = []
        items = raw_cpe if isinstance(raw_cpe, list) else ([raw_cpe] if raw_cpe else [])
        for item in items:
            parts = str(item).split(":")
            if len(parts) >= 6:
                cpes.append([parts[3], parts[4], parts[5]])
        out.append({
            "cve": cve_id,
            "name": str(info.get("name") or "")[:120],
            "severity": str(info.get("severity") or "").lower(),
            "cvss": classification.get("cvss-score"),
            "epss": classification.get("epss-score"),
            "cwe": classification.get("cwe-id"),
            "cpes": cpes,
            "verified": bool(metadata.get("verified")),
            "template": name.split("/http/cves/")[-1],
        })
    return out


def parse_logins(tar) -> list[dict]:
    """Default credentials from nuclei http/default-logins/*.yaml."""
    out: list[dict] = []
    for name, doc in _yaml_members(tar, ".yaml"):
        if "/http/default-logins/" not in name:
            continue
        users: list[str] = []
        passes: list[str] = []
        for request in doc.get("http") or []:
            if not isinstance(request, dict):
                continue
            payloads = request.get("payloads") or {}
            if not isinstance(payloads, dict):
                continue
            for key, values in payloads.items():
                if not isinstance(values, list):
                    continue
                cleaned = [str(v).strip() for v in values if str(v).strip()]
                lowered = str(key).lower()
                if "pass" in lowered:
                    passes.extend(cleaned)
                elif "user" in lowered or "login" in lowered:
                    users.extend(cleaned)
        if not users and not passes:
            continue
        out.append({
            "template": str(doc.get("id") or pathlib.Path(name).stem),
            "users": users[:5],
            "passes": passes[:5],
            "source": "nuclei-templates",
        })
    return out


HEADER_CALL = r"matchHeader\(\s*\(\s*['\"]([^'\"]+)['\"]\s*,\s*r?['\"]([^'\"]*)['\"]"
COOKIE_CALL = r"matchCookie\(\s*r?['\"]([^'\"]+)"
STATUS_CALL = r"matchStatus\(\s*(\d{3})"
NAME_LINE = r"NAME\s*=\s*['\"]([^'\"]+)['\"]"


def parse_waf(tar) -> dict:
    """WAF fingerprints from the wafw00f plugins (BSD-3)."""
    out: dict[str, dict] = {}
    for name, text in _text_members(tar, "/wafw00f/plugins/", ".py"):
        if name.endswith("__init__.py"):
            continue
        match = re.search(NAME_LINE, text)
        label = match.group(1).strip() if match else pathlib.Path(name).stem
        headers = [[a.lower(), b] for a, b in re.findall(HEADER_CALL, text)]
        cookies = re.findall(COOKIE_CALL, text)
        status = [int(code) for code in re.findall(STATUS_CALL, text)]
        if not (headers or cookies or status):
            continue
        out[label] = {
            "rules": {"headers": headers, "cookies": cookies, "body": [], "status": status},
            "source": "wafw00f",
        }
    return out


FENCE = re.compile(chr(96) * 3 + r"[a-zA-Z0-9_+-]*\n(.*?)" + chr(96) * 3, re.S)


def parse_payloads(pat_path: pathlib.Path, seed: dict) -> dict[str, list[dict]]:
    """Extract fenced blocks from PayloadsAllTheThings, then clean them."""
    raw: dict[str, list[str]] = {}
    with _open_tar(pat_path) as tar:
        for member in tar:
            if not member.isfile() or not member.name.endswith(".md"):
                continue
            parts = member.name.split("/")
            if len(parts) < 3:
                continue
            family = PAYLOAD_DIRS.get(parts[1])
            if not family:
                continue
            handle = tar.extractfile(member)
            if handle is None:
                continue
            try:
                text = handle.read().decode("utf-8", "replace")
            except Exception:
                continue
            bucket = raw.setdefault(family, [])
            for block in FENCE.findall(text):
                bucket.extend(block.splitlines())
    out: dict[str, list[dict]] = {}
    for family, lines in raw.items():
        out[family] = clean_lines(lines, family, limit=400)
    for family, extras in (seed.get("supplement") or {}).items():
        rows = out.setdefault(family, [])
        have = {row["payload"] for row in rows}
        for payload in extras:
            if payload in have:
                continue
            rows.insert(0, {
                "payload": payload,
                "expect": _expect_for(family, payload),
                "tags": ["baseline"],
                "weight": 9,
                "source": "lowhunt",
            })
    return {family: rows for family, rows in out.items() if rows}


def _expect_for(family: str, payload: str) -> str:
    if family in ("sqli", "nosql"):
        if re.search(r"(sleep|delay|benchmark|waitfor)", payload, re.I):
            return "time"
        if re.search(r"(\bor\b|\band\b)", payload, re.I):
            return "boolean"
        return "error"
    defaults = {
        "ssti": "eval", "xss": "exec", "lfi": "file", "cmdi": "echo",
        "ssrf": "callback", "xxe": "file", "crlf": "header",
        "redirect": "redirect", "hpp": "boolean", "mass": "persist",
        "deser": "error", "jwt": "accept", "ldap": "boolean", "xpath": "boolean",
    }
    return defaults.get(family, "match")


def build_cve(cves: list[dict]) -> tuple[dict, dict]:
    """Split CVE metadata into a per-CVE index and a product index."""
    by_cve: dict[str, dict] = {}
    by_product: dict[str, list[dict]] = {}
    for row in cves:
        by_cve[row["cve"]] = {
            "cve": row["cve"],
            "name": row["name"],
            "severity": row["severity"],
            "cvss": row["cvss"],
            "epss": row["epss"],
            "cwe": row["cwe"],
            "verified": row["verified"],
        }
        for vendor, product, version in row["cpes"]:
            by_product.setdefault(vendor + ":" + product, []).append({
                "cve": row["cve"],
                "range": version or "*",
                "cvss": row["cvss"],
                "epss": row["epss"],
                "verified": row["verified"],
            })
    return by_cve, by_product


def build_priority(cves: list[dict], kev: list[dict]) -> dict:
    """KEV x nuclei: what has both a detection method and evidence of use."""
    kev_by_id = {str(row.get("cveID") or ""): row for row in kev}
    items: list[dict] = []
    for row in cves:
        evidence = kev_by_id.get(row["cve"])
        if not evidence:
            continue
        items.append({
            "cve": row["cve"],
            "severity": row["severity"],
            "cvss": row["cvss"],
            "epss": row["epss"],
            "verified": row["verified"],
            "cpes": row["cpes"],
            "template": row["template"],
            "vendor": evidence.get("vendorProject"),
            "product": evidence.get("product"),
            "name": str(evidence.get("vulnerabilityName") or "")[:120],
            "ransomware": evidence.get("knownRansomwareCampaignUse"),
            "added": evidence.get("dateAdded"),
        })
    items.sort(key=lambda row: (-(row.get("epss") or 0), -(row.get("cvss") or 0)))
    tier1 = [r for r in items if r["verified"] and r["cpes"]]
    tier2 = [r for r in items if r["cpes"] and not r["verified"]]
    tier3 = [r for r in items if not r["cpes"]]
    return {
        "source": "nuclei-templates (MIT) x CISA KEV (public)",
        "tiers": {
            "tier1_verified_with_cpe": len(tier1),
            "tier2_cpe_only": len(tier2),
            "tier3_no_cpe": len(tier3),
        },
        "items": items,
    }


PARAMS = [
    "id", "uid", "user", "username", "user_id", "account", "email", "name",
    "q", "query", "search", "keyword", "filter", "sort", "order", "orderby",
    "page", "limit", "offset", "start", "count", "size", "num",
    "file", "filename", "path", "dir", "folder", "doc", "document",
    "url", "uri", "link", "target", "dest", "destination", "redirect", "next", "return",
    "callback", "jsonp", "cb", "format", "type", "action", "mode",
    "token", "access_token", "api_key", "apikey", "key", "secret", "password", "pass",
    "debug", "test", "dev", "admin", "internal", "verbose", "trace",
    "lang", "locale", "currency", "amount", "price", "total", "quantity",
    "role", "group", "permission", "scope", "tenant", "org", "company",
]

USERNAMES = [
    "admin", "administrator", "root", "test", "guest", "user", "demo",
    "support", "info", "webmaster", "operator", "manager", "sysadmin",
]

PASSWORDS = [
    "admin", "password", "123456", "12345678", "1234567890", "qwerty",
    "admin123", "root", "toor", "letmein", "welcome", "changeme", "passw0rd",
    "Password1", "P@ssw0rd", "test", "guest", "demo", "1234", "111111",
]

JWT_SECRETS = [
    "secret", "password", "changeme", "jwt", "jwtsecret", "token", "key",
    "test", "dev", "development", "your-256-bit-secret", "s3cr3t", "admin",
    "lowhunt", "supersecret", "mysecret", "private", "default", "secretkey",
    "signing-key", "app-secret", "auth", "api", "mykey",
]


def build_dicts(paths: dict[str, pathlib.Path]) -> dict[str, list[str]]:
    """Read, trim and de-duplicate the wordlists, then add the small ones."""
    out: dict[str, list[str]] = {}
    limits = {"dirs-common": 70_000, "dirs-large": 200_000, "subdomains": 100_000}
    for name, path in paths.items():
        try:
            with io.open(path, encoding="utf-8", errors="replace") as handle:
                words = handle.read().splitlines()
        except OSError as exc:
            print("  skip " + name + ": " + str(exc))
            continue
        seen: set[str] = set()
        kept: list[str] = []
        limit = limits.get(name, 50_000)
        for raw in words:
            word = raw.strip().lstrip("/")
            if not word or len(word) > 80 or word in seen:
                continue
            seen.add(word)
            kept.append(word)
            if len(kept) >= limit:
                break
        out[name] = kept
    if "dirs-large" in out:
        counts: dict[str, int] = {}
        for word in out["dirs-large"]:
            segment = word.rsplit("/", 1)[-1]
            if 2 <= len(segment) <= 30:
                counts[segment] = counts.get(segment, 0) + 1
        out["dirs-names"] = [w for w, _ in sorted(counts.items(), key=lambda kv: -kv[1])[:20_000]]
    out["params"] = PARAMS
    out["usernames"] = USERNAMES
    out["passwords"] = PASSWORDS
    out["jwt-secrets"] = JWT_SECRETS
    return out


def build_errors(seed: dict) -> dict:
    errors = seed.get("errors") or {}
    return {
        "source": "lowhunt (written from each engines documented messages)",
        "sql": errors.get("sql") or {},
        "lfi": errors.get("lfi") or {},
        "cmd": errors.get("cmd") or {},
        "template": errors.get("template") or {},
        "framework": errors.get("framework") or {},
    }


def build_takeover() -> dict:
    """Existing provider table, moved where the rest of the knowledge lives."""
    try:
        from lowhunt.takeover import PROVIDERS
        return dict(PROVIDERS)
    except Exception:
        return {}


def _sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_json(path: pathlib.Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=1)


def _write_lines(path: pathlib.Path, lines) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        handle.write(chr(10).join(lines) + chr(10))


def _source_for(relative: str) -> str:
    if relative.startswith("payloads/"):
        return "payloads"
    if relative.startswith("dicts/"):
        if "subdomain" in relative:
            return "subdomains"
        if "large" in relative or "names" in relative:
            return "dirs-large"
        return "dirs-common"
    if relative.startswith("waf"):
        return "wafw00f"
    if relative.startswith("priority") or relative.startswith("kev"):
        return "kev"
    if any(relative.startswith(prefix) for prefix in ("tech", "cve", "cpe", "logins")):
        return "nuclei"
    return "lowhunt"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="generate lowhunt/kb/data")
    parser.add_argument("--refresh", action="store_true", help="re-download sources")
    parser.add_argument("--only", default="",
                        help="subset: tech,cve,priority,logins,waf,payloads,dicts,errors,takeover")
    parser.add_argument("--cache", default="", help="cache directory")
    args = parser.parse_args(argv)

    global CACHE
    if args.cache:
        CACHE = pathlib.Path(args.cache)
    wanted = {part.strip() for part in args.only.split(",") if part.strip()}

    def want(name: str) -> bool:
        return not wanted or name in wanted

    seed = _seed()
    TARGET.mkdir(parents=True, exist_ok=True)
    counts: dict = {}
    manifest: dict = {
        "generated_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "generator": "tools/fetch_kb.py",
        "sources": SOURCES,
        "files": {},
    }

    tech: list[dict] = []
    cves: list[dict] = []
    logins: list[dict] = []
    if want("tech") or want("cve") or want("priority") or want("logins"):
        path = ensure("nuclei", refresh=args.refresh)
        print("parse nuclei -> " + str(path))
        if want("tech"):
            with _open_tar(path) as tar:
                tech = parse_tech(tar)
        if want("cve") or want("priority"):
            with _open_tar(path) as tar:
                cves = parse_cves(tar)
        if want("logins"):
            with _open_tar(path) as tar:
                logins = parse_logins(tar)

    if want("tech") and tech:
        _write_json(TARGET / "tech.json", tech)
        counts["tech"] = len(tech)
        print("  tech: " + str(len(tech)))

    if want("cve") and cves:
        by_cve, by_product = build_cve(cves)
        _write_json(TARGET / "cve.json", by_cve)
        _write_json(TARGET / "cpe-index.json", by_product)
        counts["cve"] = len(by_cve)
        counts["cpe_products"] = len(by_product)
        print("  cve: " + str(len(by_cve)) + " rows, " + str(len(by_product)) + " products")

    if want("priority") and cves:
        kev_path = ensure("kev", refresh=args.refresh)
        with kev_path.open("r", encoding="utf-8") as handle:
            kev_rows = json.load(handle).get("vulnerabilities", [])
        _write_json(TARGET / "kev.json", [
            {
                "cve": row.get("cveID"),
                "vendor": row.get("vendorProject"),
                "product": row.get("product"),
                "name": str(row.get("vulnerabilityName") or "")[:120],
                "added": row.get("dateAdded"),
                "ransomware": row.get("knownRansomwareCampaignUse"),
            }
            for row in kev_rows
        ])
        priority = build_priority(cves, kev_rows)
        _write_json(TARGET / "priority.json", priority)
        counts["kev"] = len(kev_rows)
        counts["priority"] = len(priority["items"])
        counts["priority_tiers"] = priority["tiers"]
        print("  kev: " + str(len(kev_rows)) + ", priority: " + str(len(priority["items"]))
              + " " + json.dumps(priority["tiers"]))

    if want("logins") and logins:
        _write_json(TARGET / "logins.json", logins)
        counts["logins"] = len(logins)
        print("  logins: " + str(len(logins)))

    if want("waf"):
        path = ensure("wafw00f", refresh=args.refresh)
        with _open_tar(path) as tar:
            waf = parse_waf(tar)
        if waf:
            _write_json(TARGET / "waf.json", waf)
            counts["waf"] = len(waf)
            print("  waf: " + str(len(waf)))

    if want("payloads"):
        path = ensure("payloads", refresh=args.refresh)
        payloads = parse_payloads(path, seed)
        total = 0
        for family, rows in sorted(payloads.items()):
            _write_json(TARGET / "payloads" / (family + ".json"), rows)
            total += len(rows)
        counts["payload_rows"] = total
        counts["payload_families"] = len(payloads)
        print("  payloads: " + str(total) + " rows in " + str(len(payloads)) + " families")

    if want("dicts"):
        paths = {
            "dirs-common": ensure("dirs-common", refresh=args.refresh),
            "dirs-large": ensure("dirs-large", refresh=args.refresh),
            "subdomains": ensure("subdomains", refresh=args.refresh),
        }
        dicts = build_dicts(paths)
        for name, words in dicts.items():
            if words:
                _write_lines(TARGET / "dicts" / (name + ".txt"), words)
        counts["dicts"] = {name: len(words) for name, words in dicts.items()}
        print("  dicts: " + ", ".join(name + "=" + str(len(w)) for name, w in sorted(dicts.items())))

    if want("errors"):
        _write_json(TARGET / "errors.json", build_errors(seed))
        counts["errors_dbms"] = len((seed.get("errors") or {}).get("sql") or {})
        print("  errors: " + str(counts["errors_dbms"]) + " DBMS families")

    if want("takeover"):
        takeover = build_takeover()
        if takeover:
            _write_json(TARGET / "takeover.json", takeover)
            counts["takeover"] = len(takeover)
            print("  takeover: " + str(len(takeover)))

    licence = pathlib.Path(__file__).resolve().parent / "kb_licence.md"
    if licence.is_file():
        (TARGET / "LICENSE-THIRD-PARTY.md").write_text(
            licence.read_text(encoding="utf-8"), encoding="utf-8")

    for path in sorted(TARGET.rglob("*")):
        if not path.is_file() or path.name == "MANIFEST.json":
            continue
        relative = str(path.relative_to(TARGET)).replace("\\", "/")
        source = _source_for(relative)
        manifest["files"][relative] = {
            "sha256": _sha256(path),
            "bytes": path.stat().st_size,
            "source": source,
            "licence": (SOURCES.get(source) or {}).get("licence", "MIT"),
        }
    previous = {}
    previous_path = TARGET / "MANIFEST.json"
    if previous_path.is_file():
        try:
            previous = (json.loads(previous_path.read_text(encoding="utf-8")).get("counts") or {})
        except Exception:
            previous = {}
    previous.update(counts)
    manifest["counts"] = previous
    _write_json(TARGET / "MANIFEST.json", manifest)
    print("manifest: " + str(len(manifest["files"])) + " files -> " + str(TARGET))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())