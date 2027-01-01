"""An APK is a zip; reading it must not require running it."""

from __future__ import annotations

import os
import struct
import tempfile
import zipfile

from lowhunt import apk

NUL2 = bytes([0, 0])


def _axml(strings: list[str]) -> bytes:
    data = b""
    offsets = []
    for text in strings:
        raw = text.encode("utf-16-le")
        offsets.append(len(data))
        data += struct.pack("<H", len(text)) + raw + NUL2
    strings_start = 28 + 4 * len(strings)
    pool_size = strings_start + len(data)
    header = struct.pack("<HHIIIIII", 0x0001, 28, pool_size, len(strings), 0, 0,
                         strings_start, 0)
    body = b"".join(struct.pack("<I", offset) for offset in offsets)
    chunk = header + body + data
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunk)) + chunk


def _apk(strings: list[str], dex: str = "") -> str:
    path = os.path.join(tempfile.mkdtemp(), "sample.apk")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", _axml(strings))
        if dex:
            archive.writestr("classes.dex", dex)
    return path


def test_the_string_pool_is_read_in_order() -> None:
    assert apk.read_strings(_axml(["alpha", "beta"])) == ["alpha", "beta"]


def test_permissions_come_from_the_manifest_namespace() -> None:
    report = apk.analyse(_apk(["android.permission.INTERNET",
                               "android.permission.CAMERA", "not_a_permission"]))
    assert report.permissions == ["android.permission.CAMERA", "android.permission.INTERNET"]


def test_a_cleartext_endpoint_is_flagged_separately() -> None:
    report = apk.analyse(_apk(["https://api.example.com/v1",
                               "http://insecure.example.net/upload"]))
    assert report.cleartext == ["http://insecure.example.net/upload"]
    assert "https://api.example.com/v1" in report.urls


def test_secrets_are_found_in_the_code_blobs() -> None:
    report = apk.analyse(_apk(["x"], dex="key=AKIA" + "C" * 16))
    assert [entry["kind"] for entry in report.secrets] == ["aws_access_key"]


def test_a_jar_that_is_not_an_apk_says_so() -> None:
    path = os.path.join(tempfile.mkdtemp(), "plain.zip")
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("readme.txt", "not an apk")
    report = apk.analyse(path)
    assert report.permissions == []
    assert "no AndroidManifest.xml" in report.note


def test_a_broken_file_does_not_raise() -> None:
    path = os.path.join(tempfile.mkdtemp(), "broken.apk")
    with open(path, "wb") as handle:
        handle.write(b"not a zip at all")
    report = apk.analyse(path)
    assert "not a readable zip" in report.note


def test_the_note_does_not_claim_a_package_name() -> None:
    report = apk.analyse(_apk(["android.permission.INTERNET"]))
    assert "package name needs the compiled tag table" in report.note
