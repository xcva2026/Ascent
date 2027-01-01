"""Mining: surface items only, never findings."""

from __future__ import annotations

import inspect

from lowhunt import mine as mine_mod

PAGE = "<p>staging: https://stg.example/api/v1</p>"
ANSWER = ('{"items": ['
          '{"kind": "endpoint", "value": "https://stg.example/api/v1"},'
          '{"kind": "param", "value": "tenant_id"},'
          '{"kind": "param", "value": "not a name"},'
          '{"kind": "endpoint", "value": "endpoint with spaces"},'
          '{"kind": "mystery", "value": "x"}]}')


def test_the_prompt_asks_for_the_agreed_shape() -> None:
    prompt = mine_mod.prompt_for(PAGE)
    assert "items" in prompt and "kind" in prompt
    assert "stg.example" in prompt


def test_only_usable_items_survive_parsing() -> None:
    items = mine_mod.parse(ANSWER)
    assert [(i.kind, i.value) for i in items] == [
        ("endpoint", "https://stg.example/api/v1"),
        ("param", "tenant_id"),
    ]


def test_a_prose_answer_yields_nothing() -> None:
    assert mine_mod.parse("I found a few endpoints.") == []
    assert mine_mod.parse('{"result": []}') == []


def test_duplicates_are_removed_and_the_list_is_capped() -> None:
    rows = ['{"kind": "param", "value": "p%d"}' % index
            for index in range(mine_mod.MAX_ITEMS + 10)]
    rows.append('{"kind": "param", "value": "p0"}')
    payload = '{"items": [' + ', '.join(rows) + ']}'
    items = mine_mod.parse(payload)
    assert len(items) == mine_mod.MAX_ITEMS
    assert len({item.value for item in items}) == mine_mod.MAX_ITEMS


def test_mining_returns_items_and_a_prompt_digest() -> None:
    items, digest = mine_mod.mine(PAGE, model="fake", ask=lambda prompt: ANSWER)
    assert len(items) == 2
    assert len(digest) == 16


def test_a_failing_model_yields_no_items_and_no_exception() -> None:
    def boom(prompt: str) -> str:
        raise OSError("ollama is not running")

    items, digest = mine_mod.mine(PAGE, model="fake", ask=boom)
    assert items == []
    assert len(digest) == 16


def test_the_module_cannot_produce_a_finding() -> None:
    source = inspect.getsource(mine_mod)
    assert "Finding(" not in source
    assert "from lowhunt.models import" not in source


def test_a_local_path_endpoint_is_accepted() -> None:
    items = mine_mod.parse('{"items": [{"kind": "endpoint", "value": "/api/v1/users?id=1"}]}')
    assert items and items[0].value.startswith("/api/")
