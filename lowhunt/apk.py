"""Read an APK without running it.

An APK is a zip; the useful parts are the binary AndroidManifest and the code blobs.
This module does four things and refuses to do a fifth:

* reads the manifest's **string pool** - that is where permission names, activity
  names and URLs literally live, and it needs no disassembler;
* collects permissions by matching the pool against the android.permission namespace,
  which is exact, not a heuristic guess about which tag used them;
* finds cleartext endpoints and credential-shaped strings in the blobs;
* says "package name needs the compiled tag table" instead of inventing one.

Calling a string pool "the manifest" would be wrong: it lists every string the file
mentions, used or not. That is why permissions are reported as "declared in the
manifest pool" and nothing is claimed about runtime behaviour.
"""

from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

__all__ = ["Report", "read_strings", "analyse", "PERMISSION"]

#: android.permission.X is a stable namespace; matching it is not a guess.
PERMISSION = re.compile(r"android\.permission\.[A-Z_]+")

#: Endpoints a mobile app hardcodes, including the ones that skip TLS.
URL = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,120}")

SECRETS = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("slack_token", re.compile(r"xox[abp]-[0-9A-Za-z\-]{10,}")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
)

#: String pool chunk type and the two encodings it can use.
RES_STRING_POOL = 0x0001
FLAG_UTF8 = 0x0100


@dataclass
class Report:
    path: str
    strings: int = 0
    permissions: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    cleartext: list[str] = field(default_factory=list)
    secrets: list[dict] = field(default_factory=list)
    note: str = ""

    def as_dict(self) -> dict:
        return {"path": self.path, "strings": self.strings,
                "permissions": self.permissions[:40], "urls": self.urls[:20],
                "cleartext": self.cleartext[:20], "secrets": self.secrets[:10],
                "note": self.note}


def _read_utf8(data: bytes, offset: int) -> str:
    """A UTF-8 pool entry: one or two length bytes, then the bytes, then a NUL."""
    first = data[offset]
    if first & 0x80:
        length = ((first & 0x7F) << 8) | data[offset + 1]
        offset += 2
    else:
        length = first
        offset += 1
    return data[offset:offset + length].decode("utf-8", "replace")


def _read_utf16(data: bytes, offset: int) -> str:
    first = int.from_bytes(data[offset:offset + 2], "little")
    if first & 0x8000:
        length = ((first & 0x7FFF) << 16) | int.from_bytes(data[offset + 2:offset + 4], "little")
        offset += 4
    else:
        length = first
        offset += 2
    return data[offset:offset + length * 2].decode("utf-16-le", "replace")


def read_strings(blob: bytes) -> list[str]:
    """Every string in a binary XML string pool, in file order."""
    if len(blob) < 8:
        return []
    kind = int.from_bytes(blob[0:2], "little")
    if kind == RES_STRING_POOL:
        pool = blob
    else:
        # The pool is the first chunk after the file header.
        pool = blake_pool(blob)
        if not pool:
            return []
    header, count = int.from_bytes(pool[2:4], "little"), int.from_bytes(pool[8:12], "little")
    flags = int.from_bytes(pool[16:20], "little")
    strings_start = int.from_bytes(pool[20:24], "little")
    if header < 28 or count <= 0 or count > 200000:
        return []
    offsets = [int.from_bytes(pool[28 + 4 * i:32 + 4 * i], "little") for i in range(count)]
    out: list[str] = []
    for offset in offsets:
        position = strings_start + offset
        if position >= len(pool):
            continue
        try:
            text = (_read_utf8(pool, position) if flags & FLAG_UTF8
                    else _read_utf16(pool, position))
        except (IndexError, ValueError):
            continue
        if text:
            out.append(text)
    return out


def blake_pool(blob: bytes) -> bytes:
    """The string-pool chunk inside a binary XML document."""
    cursor = 8
    limit = len(blob)
    while cursor + 8 <= limit:
        kind = int.from_bytes(blob[cursor:cursor + 2], "little")
        size = int.from_bytes(blob[cursor + 4:cursor + 8], "little")
        if size <= 0 or cursor + size > limit:
            return b""
        if kind == RES_STRING_POOL:
            return blob[cursor:cursor + size]
        cursor += size
    return b""


def _secrets_in(text: str) -> Iterable[dict]:
    for name, pattern in SECRETS:
        for match in pattern.finditer(text):
            yield {"kind": name, "value": match.group(0)[:80]}


def analyse(path: str | Path) -> Report:
    """Read the manifest pool and the code blobs of an APK."""
    report = Report(path=str(path))
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as error:
        report.note = "not a readable zip: " + type(error).__name__
        return report
    with archive:
        names = archive.namelist()
        manifest = next((name for name in names
                         if name == "AndroidManifest.xml"), "")
        if not manifest:
            report.note = "no AndroidManifest.xml; this may not be an APK"
            return report
        strings = read_strings(archive.read(manifest))
        report.strings = len(strings)
        joined = "\n".join(strings)
        report.permissions = sorted(set(PERMISSION.findall(joined)))
        # Code blobs: dex plus whatever resource text the app ships.
        blobs = [name for name in names
                 if name.endswith(".dex") or name.startswith("res/raw/")]
        text_parts = [joined]
        for name in blobs[:12]:
            try:
                text_parts.append(archive.read(name).decode("latin-1", "replace"))
            except (KeyError, OSError):
                continue
        haystack = "\n".join(text_parts)
        report.urls = sorted(set(URL.findall(haystack)))[:40]
        report.cleartext = [url for url in report.urls if url.startswith("http://")][:20]
        seen: set[str] = set()
        for entry in _secrets_in(haystack):
            if entry["value"] not in seen:
                seen.add(entry["value"])
                report.secrets.append(entry)
        report.note = ("permissions are declared in the manifest string pool; the "
                       "package name needs the compiled tag table, so it is not reported")
    return report
