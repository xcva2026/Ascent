"""Facade over the check contract and its runtime context.

Split in two because they have different lifetimes - the contract is static and
imported at discovery time, the context is built per target. Kept as one import
site because every check needs both, and because a stable import path is worth
more than a shorter one.
"""

from __future__ import annotations

from lowhunt.checks.context import CheckContext
from lowhunt.checks.contract import (
    BaseCheck,
    CheckMeta,
    ObservationCheck,
    TargetCheck,
    all_metas,
    clear_registry,
    register,
    registry_snapshot,
)

__all__ = [
    "BaseCheck",
    "CheckContext",
    "CheckMeta",
    "ObservationCheck",
    "TargetCheck",
    "all_metas",
    "clear_registry",
    "register",
    "registry_snapshot",
]
