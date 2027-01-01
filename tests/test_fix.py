"""F5: a plan is not a patch, and verification is not a promise.

The tests protect three properties: the module never writes to a file, the diff
it produces is valid unified diff text, and verification reports the checks that
still fire rather than only the ones that went quiet.
"""

from __future__ import annotations

from lowhunt.fix.plan import FixPlan, Hunk, build
from lowhunt.fix.verify import Verification, verify


class _Finding:
    def __init__(self, check_id="LH-HDR-003", header="content-security-policy"):
        self.check_id = check_id
        self.url = "https://example.com/"
        self.meta = {"header": header}


def test_plan_renders_a_unified_diff():
    plan = build(_Finding())
    text = plan.render()
    assert text.startswith("---")
    assert "Content-Security-Policy: default-src" in text
    assert plan.silences == ("LH-HDR-003",)


def test_unknown_header_yields_an_empty_plan():
    plan = build(_Finding(check_id="LH-X", header="x-not-a-header"))
    assert plan.is_empty()
    assert plan.render() == ""


def test_plan_never_touches_the_filesystem(tmp_path):
    before = sorted(p.name for p in tmp_path.iterdir())
    build(_Finding())
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_hunk_diff_is_stable_for_identical_text():
    assert Hunk(path="a", old="x\n", new="x\n").diff() == ""


def test_verification_separates_silenced_from_persisting():
    plan = FixPlan(silences=("LH-A", "LH-B"))
    result = verify(plan, {"LH-A": 3, "LH-B": 2}, {"LH-A": 0, "LH-B": 1})
    assert result.silenced == ["LH-A"]
    assert result.persisting == ["LH-B"]
    assert result.as_dict()["before"] == {"LH-A": 3, "LH-B": 2}


def test_verification_of_a_check_that_never_fired_is_not_silenced():
    plan = FixPlan(silences=("LH-C",))
    result = verify(plan, {"LH-C": 0}, {"LH-C": 0})
    assert result.silenced == [] and result.persisting == []
    assert isinstance(result, Verification)
