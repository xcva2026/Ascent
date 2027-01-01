"""Case-insensitive, read-only header collection.

Exists so nothing outside this package touches ``httpx.Headers``. That keeps the
HTTP library swappable and - more practically - removes the defensive
``try/except`` every check used to need around header access.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Iterable, Iterator

if TYPE_CHECKING:                      # pragma: no cover - typing only
    import httpx


class Headers:
    """Ordered multi-map with case-insensitive keys and first-value ``get``."""

    __slots__ = ("_pairs", "_map")

    def __init__(
        self,
        pairs: Iterable[tuple[str, str]] = (),
        extra: Iterable[tuple[str, str]] = (),
    ) -> None:
        # The second argument exists so a caller can append repeated headers
        # (a second Content-Security-Policy, a second Allow) without rebuilding
        # the whole collection - the duplicate-header checks need that shape.
        self._pairs: tuple[tuple[str, str], ...] = tuple(
            (str(key), str(value)) for key, value in pairs
        ) + tuple((str(key), str(value)) for key, value in extra)
        index: dict[str, list[str]] = {}
        for key, value in self._pairs:
            index.setdefault(key.lower(), []).append(value)
        self._map: dict[str, list[str]] = index

    # -- reads ------------------------------------------------------------- #

    def get(self, name: str, default: str = "") -> str:
        values = self._map.get(name.lower())
        return values[0] if values else default

    def get_all(self, name: str) -> list[str]:
        return list(self._map.get(name.lower(), ()))

    def items(self) -> Iterator[tuple[str, str]]:
        return iter(self._pairs)

    def keys(self) -> Iterator[str]:
        return (key for key, _ in self._pairs)

    def values(self) -> Iterator[str]:
        return (value for _, value in self._pairs)

    def to_dict(self) -> dict[str, str]:
        """Last value wins - convenient for logging, lossy for repeated headers."""
        return {key: value for key, value in self._pairs}

    # -- dunder ------------------------------------------------------------ #

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name.lower() in self._map

    def __getitem__(self, name: str) -> str:
        value = self.get(name)
        if not value:
            raise KeyError(name)
        return value

    def __iter__(self) -> Iterator[str]:
        return self.keys()

    def __len__(self) -> int:
        return len(self._pairs)

    def __bool__(self) -> bool:
        return bool(self._pairs)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Headers):
            return self._pairs == other._pairs
        return NotImplemented

    def __repr__(self) -> str:  # pragma: no cover - diagnostics only
        return f"Headers({len(self._pairs)} pairs)"

    # -- construction ------------------------------------------------------ #

    @classmethod
    def from_httpx(cls, source: "httpx.Headers") -> "Headers":
        try:
            return cls(source.multi_items())
        except AttributeError:  # pragma: no cover - defensive
            return cls(source.items())


EMPTY_HEADERS = Headers()


__all__ = ["EMPTY_HEADERS", "Headers"]
