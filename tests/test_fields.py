"""Report fields: written, read, and the gap between them."""

from __future__ import annotations

from lowhunt import fields


def test_the_producer_is_read_from_the_ast() -> None:
    source = '''
class S:
    def as_dict(self):
        return {"alpha": 1, "beta": 2}
'''
    assert fields.produced_keys(source) == {"alpha", "beta"}


def test_scoped_reads_do_not_match_every_dict() -> None:
    text = 'x = other.get("noise")\ny = stats.get("beta")\nz = stats["alpha"]'
    assert fields.read_keys(text) == {"alpha", "beta"}


def test_a_missing_key_is_reported() -> None:
    contract = fields.check(produced={"alpha"}, consumers=())
    contract.read = {"ghost"}
    assert contract.missing == ["ghost"]


def test_an_unread_key_is_reported_unless_it_is_documented() -> None:
    contract = fields.check(produced={"alpha", "rate_samples"}, consumers=())
    assert contract.unread == ["alpha"]


def test_the_real_contract_is_clean() -> None:
    contract = fields.check()
    assert contract.missing == []
    assert contract.unread == []
    assert contract.produced
