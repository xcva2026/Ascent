"""Slot delivery is the only door a payload walks through; test where it can stick.

Every assertion here is about the *rebuilt* request being faithful: a payload that
arrives mangled, or a form that loses its csrf field, produces a silent "not
vulnerable" - the failure mode this project exists to avoid.
"""

from __future__ import annotations

from lowhunt.crawl import parse_page
from lowhunt.inject import build, deliver, json_slot, slots
from lowhunt.models import Observation
from lowhunt.transport import RequestRecord, Snapshot

PAGE = ('<html><body>'
        '<a href="/a?p=1&amp;q=2">x</a>'
        '<form method="post" action="/save">'
        '<input name="title" value="hello"><input name="csrf" value="tok"></form>'
        '<form method="post" action="/login">'
        '<input name="user" value="u"><input name="pass" type="password"></form>'
        '<form method="get" action="/search"><input name="s" value="x"></form>'
        '</body></html>')


def _observation(url: str = "http://h/a?p=1&q=2") -> Observation:
    parsed = parse_page(PAGE, url)
    snapshot = Snapshot(request=RequestRecord(method="GET", url=url), status=200)
    return Observation(url=url, snapshot=snapshot, forms=tuple(parsed.forms),
                       links=tuple(parsed.links))


def test_query_slots_are_found_for_every_parameter() -> None:
    found = slots(_observation())
    assert [(s.location, s.name) for s in found if s.location == "query"] == [
        ("query", "p"), ("query", "q")]


def test_a_query_payload_is_url_encoded_and_other_parameters_survive() -> None:
    slot = [s for s in slots(_observation()) if s.name == "p"][0]
    url, kwargs = deliver(slot, "<x>", "http://h/a?p=1&q=2")
    assert "%3Cx%3E" in url
    assert "q=2" in url
    assert kwargs == {}


def test_a_hash_in_the_payload_does_not_become_a_fragment() -> None:
    slot = [s for s in slots(_observation()) if s.name == "q"][0]
    url, _ = deliver(slot, "a#b", "http://h/a?p=1&q=2")
    assert "%23" in url
    assert url.count("#") == 0


def test_a_form_with_a_password_field_is_never_probed() -> None:
    names = [s.name for s in slots(_observation()) if s.location == "form"]
    assert "user" not in names and "pass" not in names
    assert "title" in names                      # the other form is fair game


def test_a_get_form_is_not_a_body_slot() -> None:
    names = [s.name for s in slots(_observation()) if s.location == "form"]
    assert "s" not in names


def test_a_form_slot_keeps_the_fields_it_does_not_replace() -> None:
    slot = [s for s in slots(_observation())
            if s.location == "form" and s.name == "title"][0]
    kwargs = build(slot, "PAYLOAD")
    assert kwargs["data"]["csrf"] == "tok"
    assert kwargs["data"]["title"] == "PAYLOAD"
    assert kwargs["headers"]["Content-Type"].startswith("application/x-www-form")


def test_a_json_slot_keeps_the_other_fields_and_sets_the_content_type() -> None:
    kwargs = build(json_slot("http://h/api", "id", (("keep", "1"),)), "9")
    assert '"keep": "1"' in kwargs["data"]
    assert '"id": "9"' in kwargs["data"]
    assert kwargs["headers"]["Content-Type"] == "application/json"


def test_the_parameter_budget_caps_query_slots() -> None:
    found = slots(_observation(), max_params=1)
    query = [s for s in found if s.location == "query"]
    assert len(query) == 1


def test_forms_can_be_switched_off_entirely() -> None:
    found = slots(_observation(), allow_forms=False)
    assert all(s.location == "query" for s in found)


def test_the_same_parameter_is_only_one_slot() -> None:
    url = "http://h/a?p=1&p=2"
    found = [s for s in slots(_observation(url)) if s.location == "query"]
    assert [s.name for s in found].count("p") == 1


# -- pieces the older file covered, kept here so nothing drifted away -------------


def test_the_slot_key_is_location_plus_name() -> None:
    from lowhunt.inject import Slot

    assert Slot(location="query", name="q").key == "query:q"
    assert Slot(location="json", name="id").key == "json:id"


def test_form_fields_keep_name_value_pairs_and_drop_unnamed_inputs() -> None:
    from lowhunt.inject import _form_fields

    parsed = parse_page('<form method="post"><input value="orphan">'
                        '<input name="a" value="1"></form>', "http://h/")
    assert _form_fields(parsed.forms[0]) == (("a", "1"),)


def test_deliver_falls_back_to_the_base_url_when_the_slot_has_none() -> None:
    from lowhunt.inject import Slot

    url, kwargs = deliver(Slot(location="query", name="q"), "v", "http://h/base")
    assert url.startswith("http://h/base")
    assert kwargs == {}


def test_build_for_a_query_slot_returns_params_not_a_url() -> None:
    from lowhunt.inject import Slot

    assert build(Slot(location="query", name="q"), "v") == {"params": {"q": "v"}}
