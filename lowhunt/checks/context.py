"""Per-target runtime context handed to every check.

Owns three things a check needs at run time and cannot safely own itself:

* the outbound doorway (scope-gated ``get``/``post``/...);
* the **claim ledger** - atomic caps on how much work one check may spend, which
  cannot live on the check instance because instances are shared across pages;
* the **scratch store** - compute-once values such as a soft-404 baseline that
  several checks may want.

All of it is keyed by an explicit string rather than an attribute so that two
checks can never accidentally collide.
"""

from __future__ import annotations

from typing import Any, Callable, TYPE_CHECKING

from lowhunt.config import ScanConfig
from lowhunt.models import Target
from lowhunt.protocols import TransportProtocol
from lowhunt.scope import Scope
from lowhunt.snapshot import Snapshot
from lowhunt.utils import rand_token

if TYPE_CHECKING:
    from lowhunt.transport import Transport


class CheckContext:
    """Everything a check is allowed to touch, in one object."""

    __slots__ = ("config", "transport", "target", "scope", "_token", "_claims", "_scratch")

    def __init__(
        self,
        config: ScanConfig,
        transport: "Transport | TransportProtocol",
        target: Target,
        scope: Scope,
    ) -> None:
        self.config = config
        self.transport = transport
        self.target = target
        self.scope = scope
        self._token: str | None = None
        self._claims: dict[str, int] = {}
        self._scratch: dict[str, Any] = {}

    # -- coordinates ------------------------------------------------------- #

    @property
    def origin(self) -> str:
        return self.target.origin

    @property
    def root(self) -> str:
        return self.target.root

    def url(self, path: str) -> str:
        if path.startswith(("http://", "https://")):
            return path
        return self.origin + ("/" + path.lstrip("/") if path else "/")

    # -- I/O --------------------------------------------------------------- #

    async def get(self, url: str, **kwargs: Any) -> Snapshot | None:
        if not self.scope.allows(url):
            return None
        return await self.transport.get(url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> Snapshot | None:
        if not self.scope.allows(url):
            return None
        return await self.transport.head(url, **kwargs)

    async def request(self, method: str, url: str, **kwargs: Any) -> Snapshot | None:
        if not self.scope.allows(url):
            return None
        return await self.transport.request(method, url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> Snapshot | None:
        if not self.scope.allows(url):
            return None
        return await self.transport.post(url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> Snapshot | None:
        if not self.scope.allows(url):
            return None
        return await self.transport.options(url, **kwargs)

    # -- helpers ----------------------------------------------------------- #

    def burst(self, width: int):
        """Reserve in-flight slots for a check that needs real concurrency."""
        return self.transport.burst(width)

    @property
    def budget_left(self) -> int:
        """Remaining head-room for *active* checks (separate from crawl budget)."""
        return max(0, min(self.transport.budget_left, self.config.active_budget))

    def random_token(self, prefix: str = "lhw") -> str:
        """Stable per-context marker, so repeated probes correlate in logs."""
        if self._token is None:
            self._token = rand_token(prefix)
        return self._token

    def fresh_token(self, prefix: str = "lhw") -> str:
        return rand_token(prefix)

    # -- per-target ledger -------------------------------------------------- #

    def claim(self, key: str, limit: int) -> bool:
        """Reserve one of ``limit`` slots under ``key``; False once exhausted.

        Atomic in practice: the read-modify-write contains no ``await``, so no
        other coroutine can interleave inside it. This is what lets a check cap
        its own work per target regardless of how many pages the crawl feeds it
        - a counter on the *instance* would race, because instances are shared.
        """
        used = self._claims.get(key, 0)
        if used >= limit:
            return False
        self._claims[key] = used + 1
        return True

    def claims_used(self, key: str) -> int:
        return self._claims.get(key, 0)

    # -- per-target memo ---------------------------------------------------- #

    def scratch(self, key: str, factory: Callable[[], Any]) -> Any:  # noqa: ANYSIG
        """Compute-once storage shared by every check on this target."""
        if key not in self._scratch:
            self._scratch[key] = factory()
        return self._scratch[key]

    def scratch_get(self, key: str, default: object = None) -> Any:  # noqa: ANYSIG
        return self._scratch.get(key, default)

    def scratch_set(self, key: str, value: object) -> None:
        self._scratch[key] = value


__all__ = ["CheckContext"]
