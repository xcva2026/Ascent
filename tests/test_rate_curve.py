"""The HTML report draws the scan rate (roadmap E4).

The curve exists because a rate that collapses halfway explains a report full of
"not found" better than any sentence - and because the numbers behind it are gone
once the scan ends.
"""

from __future__ import annotations

from lowhunt.models import ScanResult, Target
from lowhunt.report.html import HtmlReporter


def result_with(samples) -> ScanResult:
    target = Target.parse("http://127.0.0.1:1")
    result = ScanResult(target=target)
    result.stats.rate_samples = samples
    result.stats.elapsed_s = 10.0
    return result


def test_two_samples_draw_a_polyline():
    report = HtmlReporter().render(result_with([[0.0, 0], [1.0, 40], [2.0, 80]]))
    assert "polyline" in report
    assert "requests/s" in report.lower() or "请求/s" in report


def test_a_single_sample_draws_nothing():
    assert "polyline" not in HtmlReporter().render(result_with([[0.0, 10]]))


def test_a_flat_zero_rate_draws_nothing():
    assert "polyline" not in HtmlReporter().render(result_with([[0.0, 0], [1.0, 0]]))


def test_the_curve_is_bounded_by_the_fastest_second():
    report = HtmlReporter().render(result_with([[0.0, 0], [1.0, 10], [2.0, 40]]))
    assert "peak 30.0" in report
