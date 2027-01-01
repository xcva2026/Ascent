"""The request graph: which page led to which endpoint.

A list of endpoints answers "what exists". It does not answer "how do I get there",
and the second question is the one that matters for authorisation: a protected page
reached from the admin menu and the same page reached from a user menu are different
bugs waiting to happen.

Nodes are endpoints, edges are (source, target, kind). The graph is built from what
the crawler and the surface harvester already saw, so it costs no requests.
"""

from __future__ import annotations

from dataclasses import dataclass, field

__all__ = ["Graph", "MAX_EDGES", "MAX_NODES"]

#: Caps. A graph is a map, not a transcript: beyond this the picture stops being
#: readable and the report stops fitting on a page.
MAX_EDGES = 600
MAX_NODES = 400


@dataclass(slots=True)
class Graph:
    """Endpoints and the links between them."""

    nodes: dict[str, set[str]] = field(default_factory=dict)   # path -> kinds
    edges: list[tuple[str, str, str]] = field(default_factory=list)

    def add(self, source: str, target: str, kind: str) -> None:
        if not source or not target or source == target:
            return
        if len(self.nodes) > MAX_NODES or len(self.edges) >= MAX_EDGES:
            return
        self.nodes.setdefault(source, set()).add("page")
        self.nodes.setdefault(target, set()).add(kind)
        edge = (source, target, kind)
        if edge not in self.edges:
            self.edges.append(edge)

    def sources_of(self, target: str) -> list[str]:
        return sorted({source for source, to, _ in self.edges if to == target})

    def as_dict(self) -> dict[str, object]:
        by_kind: dict[str, int] = {}
        for _source, _target, kind in self.edges:
            by_kind[kind] = by_kind.get(kind, 0) + 1
        fan_in = sorted(((len(self.sources_of(node)), node) for node in self.nodes),
                        reverse=True)[:5]
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "by_kind": by_kind,
            #: pages with many parents are the shared entry points; a reader looks
            #: at those first when deciding where authorisation belongs
            "most_linked": [{"path": path, "sources": count} for count, path in fan_in],
        }

