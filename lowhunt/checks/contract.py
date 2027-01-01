"""The check contract and the registry.

Deliberately holds *only* two things: what a check is, and how it is found.
The runtime scratch space a check is handed lives in
:mod:`lowhunt.checks.context`, because those are different lifetimes - the
contract is static, the context is per-target.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Iterable, Type

from lowhunt.models import Confidence, Evidence, Finding, Observation, Severity, Target

if TYPE_CHECKING:                      # pragma: no cover - typing only
    from lowhunt.checks.context import CheckContext


@dataclass(slots=True, frozen=True)
class CheckMeta:
    """Static description of a check: what a report needs to be readable."""

    id: str
    name: str
    severity: Severity
    summary: str
    remediation: str = ""
    cwe: tuple[str, ...] = ()
    owasp: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    enabled: bool = True
    #: mutations (PUT/DELETE/POST-to-unknown) require --aggressive
    aggressive: bool = False
    #: rough request cost per target, used for budgeting and ordering
    cost: int = 0

    def __post_init__(self) -> None:
        if not self.id or not self.id.replace("-", "").replace("_", "").isalnum():
            raise ValueError(f"invalid check id: {self.id!r}")
        if not isinstance(self.severity, Severity):
            raise TypeError(f"{self.id}: severity must be a Severity")


class BaseCheck(abc.ABC):
    """Subclasses declare ``meta`` and implement ``run``."""

    meta: CheckMeta

    def __init__(self) -> None:
        if not isinstance(getattr(self, "meta", None), CheckMeta):
            raise TypeError(f"{type(self).__name__} must define a class-level `meta`")

    # -- identity ---------------------------------------------------------- #

    @property
    def id(self) -> str:
        return self.meta.id

    @property
    def severity(self) -> Severity:
        return self.meta.severity

    # -- execution --------------------------------------------------------- #

    @abc.abstractmethod
    async def run(self, ctx: "CheckContext",
                  subject: Target | Observation) -> Iterable[Finding]:
        """Investigate ``subject`` and return findings."""

    # -- finding helper ---------------------------------------------------- #

    def finding(
        self,
        *,
        url: str,
        summary: str,
        evidence: Evidence | None = None,
        severity: Severity | None = None,
        confidence: Confidence | None = None,
        detail: str = "",
        title: str | None = None,
        slot: str = "",
        **meta: Any,
    ) -> Finding:
        md = self.meta
        payload = dict(meta)
        if slot:
            payload["slot"] = slot
        return Finding(
            check_id=md.id,
            title=title or md.name,
            severity=severity if severity is not None else md.severity,
            url=url,
            summary=summary,
            remediation=md.remediation,
            detail=detail,
            confidence=confidence if confidence is not None else Confidence.FIRM,
            cwe=md.cwe,
            owasp=md.owasp,
            tags=md.tags,
            evidence=evidence or Evidence(),
            meta=payload,
        )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<{type(self).__name__} {self.meta.id}>"


class ObservationCheck(BaseCheck):
    """Per-page check. ``subject`` is an :class:`~lowhunt.models.Observation`."""

    @abc.abstractmethod
    async def run(self, ctx: "CheckContext", subject: Observation) -> Iterable[Finding]:
        ...


class TargetCheck(BaseCheck):
    """Per-target check. ``subject`` is a :class:`~lowhunt.models.Target`."""

    @abc.abstractmethod
    async def run(self, ctx: "CheckContext", subject: Target) -> Iterable[Finding]:
        ...


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #

_REGISTRY: dict[str, Type[BaseCheck]] = {}


def register(cls: Type[BaseCheck]) -> Type[BaseCheck]:
    """Class decorator: validates meta and files the check in the registry."""
    meta = getattr(cls, "meta", None)
    if not isinstance(meta, CheckMeta):
        raise TypeError(f"{cls.__name__}.meta must be a CheckMeta instance")
    if meta.id in _REGISTRY:
        raise ValueError(f"duplicate check id: {meta.id}")
    _REGISTRY[meta.id] = cls
    return cls


def registry_snapshot() -> dict[str, Type[BaseCheck]]:
    return dict(_REGISTRY)


def all_metas() -> list[CheckMeta]:
    return sorted((c.meta for c in _REGISTRY.values()), key=lambda m: m.id)


def clear_registry() -> None:
    """Test hook only."""
    _REGISTRY.clear()


__all__ = [
    "BaseCheck",
    "CheckMeta",
    "ObservationCheck",
    "TargetCheck",
    "all_metas",
    "clear_registry",
    "register",
    "registry_snapshot",
]
