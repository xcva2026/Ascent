"""lowhunt - async, plugin-driven scanner for low/medium severity web findings.

Public surface kept deliberately small:

    from lowhunt import ScanConfig, ScanEngine, Target, Severity

Everything else (checks, reporters) is discovered at runtime.
"""

from __future__ import annotations

__version__ = "1.0.0-b3-Pro"
__all__ = [
    "__version__",
    "ScanConfig",
    "ScanEngine",
    "ScanResult",
    "Target",
    "Severity",
    "Confidence",
    "Finding",
]

try:
    from lowhunt.config import ScanConfig
    from lowhunt.engine import ScanEngine
    from lowhunt.models import Confidence, Finding, ScanResult, Severity, Target
except ModuleNotFoundError as exc:  # pragma: no cover - bare checkout without deps
    if exc.name not in {"httpx", "rich", "yaml"}:
        raise

    _MISSING = exc

    def __getattr__(name: str):
        if name in __all__:
            raise ModuleNotFoundError(
                "missing dependency %r: run 'pip install .' "
                "(or 'pip install httpx rich PyYAML')" % _MISSING.name,
                name=_MISSING.name,
            )
        raise AttributeError(name)
