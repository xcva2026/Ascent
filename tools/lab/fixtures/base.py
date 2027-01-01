"""What a served defect needs: a route contract, not a framework.

recall_lab.py serves its 45 defects from one do_GET with a branch per path. That is
fine at 45 and unreadable at 110, so the shape here is: a family supplies routes,
each route is (path, callable) and the callable writes the response itself.

Nothing in this module runs yet - it exists so the first graduating family has a
contract to implement instead of inventing one.

Roadmap: used by the runner (tools/lab/run.py, not written yet).
Depends on: lab.defects.
Blocks: any family leaving milestone=planned.
"""

from __future__ import annotations

from typing import Callable, Protocol

from lab.defects import Defect


class Response(Protocol):
    """The little a handler may assume about the thing it answers."""

    def send(
        self,
        status: int,
        body: str,
        headers: tuple[tuple[str, str], ...] = ...,
    ) -> None:
        ...


#: one served route: the path it answers, and the callable that answers it
Route = tuple[str, Callable[[Response], None]]


def routes_for(defects: tuple[Defect, ...]) -> tuple[str, ...]:
    """The paths a family must serve; catches a declared-but-unserved defect."""
    return tuple(dict.fromkeys(defect.path for defect in defects))


__all__ = ["Response", "Route", "routes_for"]
