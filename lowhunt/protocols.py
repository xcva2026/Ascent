"""Structural interfaces for the seams that matter.

The scanner has exactly three boundaries worth typing: the transport, the
reporter and the check contract. Everything else is a dataclass.

Why Protocols instead of inheritance: `FakeTransport` in the tests implements
four methods and nothing else. Requiring it to inherit from a concrete class
would drag httpx into the test environment and make the seam heavier than the
thing it separates.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterable, Protocol, runtime_checkable

from lowhunt.models import Finding, Observation, ScanResult, Target

if TYPE_CHECKING:  # runtime import would be circular: snapshot -> headers -> models
    from lowhunt.checks.context import CheckContext
    from lowhunt.snapshot import Snapshot


@runtime_checkable
class TransportProtocol(Protocol):
    """The four calls a check is allowed to make, plus the budget it can see."""

    @property
    def budget_left(self) -> int: ...

    async def get(self, url: str, **kwargs: Any) -> "Snapshot | None": ...

    async def head(self, url: str, **kwargs: Any) -> "Snapshot | None": ...

    async def post(self, url: str, **kwargs: Any) -> "Snapshot | None": ...

    async def request(self, method: str, url: str, **kwargs: Any) -> "Snapshot | None": ...


@runtime_checkable
class ReporterProtocol(Protocol):
    name: str
    extension: str

    def render(self, result: ScanResult) -> str: ...


@runtime_checkable
class CheckProtocol(Protocol):
    id: str

    async def run(self, ctx: "CheckContext",
                  subject: Target | Observation) -> Iterable[Finding]: ...


__all__ = ["CheckProtocol", "ReporterProtocol", "TransportProtocol", "Finding", "Observation"]
