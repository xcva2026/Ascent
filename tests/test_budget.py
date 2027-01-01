"""B5: one budget for the batch, not one per target.

A twenty-host batch used to multiply the advertised rate by twenty, because each
transport owned a bucket. The ledger exists so the promise is made once.
"""

from __future__ import annotations

import asyncio

from lowhunt.budget import BudgetLedger
from lowhunt.config import ScanConfig
from lowhunt.transport import Transport


def _config(**kw) -> ScanConfig:
    base = dict(targets=["http://127.0.0.1:9"], rate=0, burst=1, max_requests=10)
    base.update(kw)
    return ScanConfig(**base)


def test_ledger_stops_at_the_ceiling():
    ledger = BudgetLedger(0, 1, 3)

    async def spend():
        return [await ledger.spend() for _ in range(5)]

    assert run_sync(spend()) == [True, True, True, False, False]
    assert ledger.left == 0
    assert ledger.ceiling == 3


def test_two_transports_share_one_ceiling():
    config = _config()
    ledger = BudgetLedger.from_config(config)
    first = Transport(config, "127.0.0.1", shared=ledger)
    second = Transport(config, "127.0.0.1", shared=ledger)

    async def spend():
        for _ in range(6):
            await first._spend_budget(1)
        left_after_first = (first.budget_left, second.budget_left)
        remaining = [await second._spend_budget(1) for _ in range(6)]
        return left_after_first, remaining

    left_after_first, remaining = run_sync(spend())
    assert left_after_first == (4, 4)
    assert remaining == [True, True, True, True, False, False]


def test_without_a_ledger_the_transport_keeps_its_own_budget():
    # ScanConfig clamps max_requests to a floor of 10, so the test asks for that.
    config = _config(max_requests=10)
    alone = Transport(config, "127.0.0.1")
    assert alone.budget_left == 10

    async def spend():
        await alone._spend_budget(1)

    run_sync(spend())
    assert alone.budget_left == 9


def run_sync(coro):
    return asyncio.new_event_loop().run_until_complete(coro)
