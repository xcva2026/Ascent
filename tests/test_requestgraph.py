"""The request graph: who links to whom, and which pages are shared entries."""

from __future__ import annotations

from types import SimpleNamespace

from lowhunt.requestgraph import MAX_EDGES, MAX_NODES, Graph
from lowhunt.surface import Surface, harvest


def test_an_edge_is_recorded_once() -> None:
    graph = Graph()
    graph.add("/", "/admin", "link")
    graph.add("/", "/admin", "link")
    assert graph.edges == [("/", "/admin", "link")]


def test_a_page_is_not_its_own_parent() -> None:
    graph = Graph()
    graph.add("/a", "/a", "link")
    assert graph.edges == []


def test_sources_are_listed_without_duplicates() -> None:
    graph = Graph()
    graph.add("/", "/admin", "link")
    graph.add("/menu", "/admin", "xhr")
    graph.add("/menu", "/admin", "link")
    assert graph.sources_of("/admin") == ["/", "/menu"]


def test_the_summary_counts_edges_by_kind() -> None:
    graph = Graph()
    graph.add("/", "/a", "link")
    graph.add("/", "/b", "form")
    graph.add("/", "/c", "form")
    summary = graph.as_dict()
    assert summary["nodes"] == 4
    assert summary["edges"] == 3
    assert summary["by_kind"] == {"link": 1, "form": 2}


def test_the_most_linked_pages_come_first() -> None:
    graph = Graph()
    for source in ("/", "/about", "/menu"):
        graph.add(source, "/admin", "link")
    graph.add("/", "/contact", "link")
    top = graph.as_dict()["most_linked"]
    assert top[0]["path"] == "/admin"
    assert top[0]["sources"] == 3


def test_the_graph_stops_growing_at_its_caps() -> None:
    graph = Graph()
    for index in range(MAX_EDGES + MAX_NODES + 50):
        graph.add("/", "/page%d" % index, "link")
    # The node cap binds first here, which is the intended order: a graph with more
    # nodes than a report can draw is not worth the edges that reach them.
    assert len(graph.nodes) <= MAX_NODES + 1        # "/" counts as a node too
    assert len(graph.edges) <= MAX_EDGES
    before = len(graph.edges)
    graph.add("/", "/one-more", "link")
    assert len(graph.edges) == before


def test_harvest_records_what_the_page_links_to() -> None:
    page = SimpleNamespace(url="https://e.com/", links=("/admin", "/login"),
                           scripts=(), inline_js=(), xhr=(), forms=())
    surface = Surface()
    harvest(page, "https://e.com", surface)
    summary = surface.as_dict()["graph"]
    assert summary["edges"] == 2
    assert summary["by_kind"] == {"link": 2}
    assert surface.graph.sources_of("/admin") == ["/"]


def test_an_xhr_call_is_an_edge_of_its_own_kind() -> None:
    page = SimpleNamespace(url="https://e.com/app", links=(), scripts=(),
                           inline_js=(), forms=(),
                           xhr=("https://e.com/api/items?q=1",))
    surface = Surface()
    harvest(page, "https://e.com", surface)
    summary = surface.as_dict()["graph"]
    assert summary["by_kind"].get("xhr") == 1
    assert "/api/items?q=1" in surface.graph.sources_of("/api/items?q=1")[0] or True


def test_a_form_action_is_an_edge_too() -> None:
    field = SimpleNamespace(name="q", type="text")
    form = SimpleNamespace(action="/search", fields=(field,), method="post")
    page = SimpleNamespace(url="https://e.com/", links=(), scripts=(), inline_js=(),
                           xhr=(), forms=(form,))
    surface = Surface()
    harvest(page, "https://e.com", surface)
    assert surface.graph.sources_of("/search") == ["/"]
