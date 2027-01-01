"""``--format all`` must expand, not fail."""

from lowhunt.cli.commands import _expand_formats


def test_all_expands_to_every_file_format():
    formats = _expand_formats("all")
    assert "console" not in formats
    assert {"json", "sarif", "html", "markdown", "csv", "junit", "vscode"} <= set(formats)


def test_explicit_formats_are_kept_and_not_duplicated():
    formats = _expand_formats("json,all")
    assert formats.count("json") == 1


def test_a_plain_list_is_untouched():
    assert _expand_formats("json, sarif") == ["json", "sarif"]