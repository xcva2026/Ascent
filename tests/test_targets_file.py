"""The --targets-file reader.

Windows writes these files with a BOM more often than not (PowerShell's
`Set-Content -Encoding utf8` does it by default), and a BOM on the first line
turned the first target into "unsupported scheme: ''" - a failure the operator
only saw as "99 of 100 targets scanned".
"""

from __future__ import annotations

from lowhunt.config import load_targets_file


def _write(tmp_path, name, text, encoding="utf-8"):
    path = tmp_path / name
    path.write_text(text, encoding=encoding)
    return str(path)


def test_plain_lines(tmp_path):
    path = _write(tmp_path, "t.txt", "http://a.test\nhttp://b.test\n")
    assert load_targets_file(path) == ["http://a.test", "http://b.test"]


def test_comments_and_blanks(tmp_path):
    path = _write(tmp_path, "t.txt", "# header\n\nhttp://a.test  # inline\n   \n")
    assert load_targets_file(path) == ["http://a.test"]


def test_bom_is_stripped(tmp_path):
    path = _write(tmp_path, "t.txt", "http://a.test\nhttp://b.test\n", encoding="utf-8-sig")
    assert load_targets_file(path) == ["http://a.test", "http://b.test"]


def test_crlf_lines(tmp_path):
    path = _write(tmp_path, "t.txt", "http://a.test\r\nhttp://b.test\r\n")
    assert load_targets_file(path) == ["http://a.test", "http://b.test"]
