"""Concurrency under backpressure: shrink by default, grow only when asked."""

from __future__ import annotations

from conftest import run

from lowhunt.config import ScanConfig
from lowhunt.engine import _AdaptiveGate


def observe(gate, *, requests: int, backpressure: int) -> int:
    return run(gate.observe(requests=requests, backpressure=backpressure))


def test_the_default_ceiling_is_the_configured_concurrency() -> None:
    gate = _AdaptiveGate(4)
    assert gate.limit == 4
    assert gate.ceiling == 4


def test_backpressure_shrinks_the_pool() -> None:
    gate = _AdaptiveGate(4)
    observe(gate, requests=100, backpressure=40)
    assert gate.limit < 4


def test_the_pool_recovers_but_never_grows_past_the_configured_value() -> None:
    gate = _AdaptiveGate(4)
    observe(gate, requests=100, backpressure=40)
    for _ in range(6):
        observe(gate, requests=100, backpressure=0)
    assert gate.limit <= 4


def test_growth_is_opt_in_through_the_ceiling() -> None:
    gate = _AdaptiveGate(4, ceiling=8)
    for _ in range(6):
        observe(gate, requests=100, backpressure=0)
    assert gate.limit > 4
    assert gate.limit <= 8


def test_autoscale_off_keeps_the_pool_fixed() -> None:
    gate = _AdaptiveGate(3, autoscale=False)
    observe(gate, requests=100, backpressure=90)
    assert gate.limit == 3


def test_the_history_records_each_decision() -> None:
    gate = _AdaptiveGate(4)
    observe(gate, requests=100, backpressure=60)
    assert gate.history and "limit" in gate.history[-1]


def test_the_config_defaults_to_shrinking_not_growing() -> None:
    config = ScanConfig()
    assert config.autoscale is True
    assert config.autoscale_growth is False


def test_a_shrunk_pool_still_lets_one_worker_through() -> None:
    gate = _AdaptiveGate(2)
    observe(gate, requests=100, backpressure=99)
    assert gate.limit >= 1

    async def body():
        async with gate:
            return gate.limit

    assert run(body()) >= 1
