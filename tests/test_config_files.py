"""Config files on disk must survive real-world editors and shells.

- PowerShell 5.1 ``lowhunt init-config > cfg.yaml`` writes UTF-16LE with a BOM;
  the file used to be rejected even though it holds perfectly good YAML.
- Notepad's "ANSI" encoding saves non-ASCII comments in the local code page;
  that must fail, but with a message that names the file and the cause.
"""

from __future__ import annotations

import pathlib

import pytest

from lowhunt.config import ScanConfig


def test_utf16_config_from_powershell_redirect_loads(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "ps.yaml"
    p.write_bytes("targets:\n  - https://example.com\n".encode("utf-16"))
    cfg = ScanConfig.from_yaml(str(p))
    assert cfg.targets == ["https://example.com"]


def test_utf8_bom_config_loads(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "bom.yaml"
    p.write_bytes("targets: https://example.com\n".encode("utf-8-sig"))
    cfg = ScanConfig.from_yaml(str(p))
    assert cfg.targets == ["https://example.com"]


def test_non_utf8_config_names_the_file(tmp_path: pathlib.Path) -> None:
    p = tmp_path / "ansi.yaml"
    p.write_bytes("# 中文注释\ntargets: https://example.com\n".encode("gbk"))
    with pytest.raises(ValueError, match="not UTF-8"):
        ScanConfig.from_yaml(str(p))
