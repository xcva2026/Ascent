"""F2: the wordlist is the operator's, and a hit needs evidence.

The two properties worth testing: reading a wordlist never invents entries, and a
probe only counts as a hit when the response is not the site catch-all page.
"""

from __future__ import annotations

from conftest import make_snapshot

from lowhunt import brute
from lowhunt.models import Target


def test_wordlist_is_read_cleaned_and_capped(tmp_path):
    path = tmp_path / "words.txt"
    path.write_text("# comment\nadmin\n\n/admin\nadmin\nboring~\nsecret\n", encoding="utf-8")
    assert brute.load_words(str(path), limit=10) == ["admin", "secret"]


def test_missing_wordlist_raises(tmp_path):
    try:
        brute.load_words(str(tmp_path / "absent.txt"))
    except FileNotFoundError:
        return
    raise AssertionError("expected FileNotFoundError")


def test_candidate_url_joins_root_and_word():
    target = Target.parse("https://example.com/app/")
    assert brute.candidate_url(target, "/admin") == "https://example.com/admin"
    assert brute.candidate_url(target, "x.php") == "https://example.com/x.php"


def test_hit_needs_a_different_body_than_the_baseline():
    same = make_snapshot(body="<html>not found</html>")
    assert brute.looks_real(same, "<html>not found</html>") is False
    different = make_snapshot(body="<html>admin panel</html>")
    assert brute.looks_real(different, "<html>not found</html>") is True


def test_redirect_and_denied_count_as_hits():
    assert brute.looks_real(make_snapshot(status=301, body=""), "") is True
    assert brute.looks_real(make_snapshot(status=403, body="no"), "") is True
    assert brute.looks_real(make_snapshot(status=404, body="no"), "") is False
    assert brute.looks_real(None, "") is False


def test_summary_lists_paths_and_statuses():
    assert brute.summarise([("/admin", 200), ("/login", 302)]) == "/admin (200), /login (302)"


# --------------------------------------------------------------------------- #
# the probe loop
# --------------------------------------------------------------------------- #


class FakeProbe:
    """Transport stand-in: answers by path, and counts what was asked."""

    def __init__(self, answers: dict, budget: int = 100) -> None:
        self.answers = answers
        self.asked: list[str] = []
        self._budget = budget

    @property
    def budget_left(self) -> int:
        return self._budget

    async def get(self, url, **kwargs):
        self.asked.append(url)
        self._budget -= 1
        return self.answers.get(url)


def run_probe(answers, words, *, baseline="<html>not found</html>", budget=100,
              max_hits=20):
    from conftest import run

    transport = FakeProbe(answers, budget=budget)
    target = Target.parse("https://example.com")
    hits = run(brute.probe(transport, target, words, baseline=baseline,
                           max_hits=max_hits))
    return hits, transport


def test_probe_reports_only_the_paths_that_answer():
    answers = {
        "https://example.com/admin": make_snapshot(
            url="https://example.com/admin", body="<html>panel</html>"),
        "https://example.com/missing": make_snapshot(
            url="https://example.com/missing", status=404, body="nope"),
    }
    hits, transport = run_probe(answers, ["admin", "missing"])
    assert hits == [("https://example.com/admin", 200)]
    assert len(transport.asked) == 2


def test_probe_stops_at_the_first_429():
    answers = {
        "https://example.com/a": make_snapshot(
            url="https://example.com/a", status=429, body="slow down"),
    }
    hits, transport = run_probe(answers, ["a", "b", "c"])
    assert hits == []
    assert len(transport.asked) == 1          # told to stop, so it stopped


def test_probe_stops_after_two_503s_in_a_row():
    answers = {
        "https://example.com/a": make_snapshot(
            url="https://example.com/a", status=503, body="busy"),
        "https://example.com/b": make_snapshot(
            url="https://example.com/b", status=503, body="busy"),
    }
    _, transport = run_probe(answers, ["a", "b", "c"])
    assert len(transport.asked) == 2


def test_probe_stops_when_the_budget_runs_out():
    _, transport = run_probe({}, ["a", "b", "c", "d"], budget=2)
    assert len(transport.asked) == 1          # the second call sees budget_left 1


def test_probe_honours_max_hits():
    answers = {
        "https://example.com/a": make_snapshot(
            url="https://example.com/a", body="<html>a</html>"),
        "https://example.com/b": make_snapshot(
            url="https://example.com/b", body="<html>b</html>"),
    }
    hits, _ = run_probe(answers, ["a", "b"], max_hits=1)
    assert len(hits) == 1


def test_words_for_caps_and_deduplicates():
    words = brute.words_for(5)
    assert len(words) == 5
    assert len(set(words)) == len(words)


def test_words_for_accepts_extras_and_respects_the_cap():
    words = brute.words_for(3, extra=["custom", "custom", "another"])
    assert len(words) == 3
    assert "custom" in words


def test_words_for_zero_asks_for_nothing():
    assert brute.words_for(0) == []
