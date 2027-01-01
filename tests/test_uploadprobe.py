"""Upload probes: name, marker, and a verdict that includes the cleanup (A7)."""

from __future__ import annotations

from lowhunt import uploadprobe


def test_the_probe_name_is_ascii_and_not_executable():
    name = uploadprobe.probe_name("AbC-123")
    assert name == "lowhunt-abc123.txt"
    assert "/" not in name and "\\" not in name


def test_an_executable_suffix_is_refused():
    assert uploadprobe.probe_name("tok", ".php").endswith(".txt")
    assert uploadprobe.probe_name("tok", ".txt").endswith(".txt")


def test_marker_is_derived_from_the_token():
    assert uploadprobe.marker("tok") == "lowhunt-upload-tok"


def test_a_file_that_comes_back_marked_is_proven_and_cleaned():
    proven, why = uploadprobe.verdict("...lowhunt-upload-tok...", "tok", True)
    assert proven is True
    assert "removed" in why


def test_a_leftover_probe_is_still_proven_but_says_so():
    proven, why = uploadprobe.verdict("lowhunt-upload-tok", "tok", False)
    assert proven is True
    assert "by hand" in why


def test_no_marker_means_no_finding():
    assert uploadprobe.verdict("<html>nope</html>", "tok", True)[0] is False
