"""Before the first request: does this configuration need something we do not have?

Two kinds of failure, and conflating them is how a scan runs for ten minutes and then
reports nothing useful:

* a **blocker** - without it the scan cannot do what was asked at all;
* a **warning** - the scan will run, but one configured feature will quietly do nothing.

The second kind is the dangerous one, because silence looks like "no findings".

Rules live in a table rather than in a chain of ifs. Eight conditions written as eight
branches is readable once and hostile afterwards: the ninth one needs somebody to read
the whole function to know whether it is a duplicate. A table can be printed, counted
and reviewed.

This module is deliberately pure: it takes the capability facts and the configuration,
and returns sentences. Nothing here probes the network.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

__all__ = ["Rule", "RULES", "Report", "check", "describe"]


@dataclass
class Report:
    blockers: list[str]
    warnings: list[str]

    @property
    def ok(self) -> bool:
        return not self.blockers

    def as_dict(self) -> dict:
        return {"ok": self.ok, "blockers": list(self.blockers),
                "warnings": list(self.warnings)}


@dataclass(frozen=True)
class Rule:
    """One sentence about one combination. Nothing executes unless it matches."""

    name: str
    when: Callable[[Any, dict], bool]
    message: str
    blocker: bool = False


def _cap(caps: dict, key: str, expected: bool) -> bool:
    """True only when the capability was measured *and* came out as expected.

    An unknown capability never triggers a rule: the preflight may restate what was
    measured, not guess.
    """
    return caps.get(key) is expected


def _socks_entries(config: Any) -> list[str]:
    pool = str(getattr(config, "proxy_pool", "") or "")
    if "socks5" not in pool.lower():
        return []
    from lowhunt.proxypool import parse_proxies

    return parse_proxies(pool)


def _only_socks5(config: Any) -> bool:
    entries = _socks_entries(config)
    return bool(entries) and all(item.lower().startswith("socks5") for item in entries)


def _all_loopback(config: Any) -> bool:
    """True when every target is the operator's own machine."""
    targets = list(getattr(config, "targets", None) or ())
    if not targets:
        return False
    for target in targets:
        text = str(target)
        host = text.split("://", 1)[1].split("/", 1)[0] if "://" in text else text
        host = host.split(":")[0].strip("[]").lower()
        if host not in ("127.0.0.1", "localhost", "::1", "0.0.0.0"):
            return False
    return True


RULES: tuple[Rule, ...] = (
    Rule(
        name="knowledge-present",
        when=lambda config, caps: _cap(caps, "knowledge", False),
        message="the knowledge base is missing; run 'lowhunt kb fetch' first",
        blocker=True,
    ),
    Rule(
        name="socks5-only-pool",
        when=lambda config, caps: _cap(caps, "socks5", False) and _only_socks5(config),
        message=("proxy_pool contains socks5:// but socksio is not installed; those "
                 "proxies will fail and nothing can be sent"),
        blocker=True,
    ),
    Rule(
        name="socks5-mixed-pool",
        when=lambda config, caps: (_cap(caps, "socks5", False)
                                  and bool(_socks_entries(config))
                                  and not _only_socks5(config)),
        message=("proxy_pool contains socks5:// but socksio is not installed; those "
                 "proxies will fail at request time"),
    ),
    Rule(
        name="render-without-browser",
        when=lambda config, caps: (bool(getattr(config, "render", False))
                                   and _cap(caps, "browser", False)),
        message=("--render was requested but no browser was found; pages will be fetched "
                 "without executing JavaScript"),
    ),
    Rule(
        name="model-without-ollama",
        when=lambda config, caps: ((bool(getattr(config, "ai_payloads", False))
                                    or bool(getattr(config, "ai_plan", False)))
                                   and _cap(caps, "ollama", False)),
        message=("a local-model option is on but the ollama endpoint is unreachable; "
                 "those layers will stay off"),
    ),
    Rule(
        name="port-scan-without-dns",
        when=lambda config, caps: (bool(getattr(config, "port_scan", False))
                                   and _cap(caps, "dns", False)),
        message=("--port-scan needs to resolve the target host; name resolution failed "
                 "in the environment check"),
    ),
    Rule(
        name="unlimited-rate-huge-budget",
        when=lambda config, caps: (float(getattr(config, "rate", 0) or 0) == 0
                                   and int(getattr(config, "max_pages", 0) or 0) >= 1000),
        message=("rate=0 (unlimited) with max_pages >= 1000: this will hammer the target; "
                 "set --rate to something the site can absorb"),
    ),
    Rule(
        name="aggressive-huge-wordlist",
        when=lambda config, caps: (bool(getattr(config, "aggressive", False))
                                   and int(getattr(config, "dir_brute", 0) or 0) >= 10000),
        message=("--aggressive with a directory list of 10000+ entries looks like an "
                 "attack, not a scan; cut the list or drop --aggressive"),
    ),
    Rule(
        name="big-wordlist-remote",
        when=lambda config, caps: (int(getattr(config, "dir_brute", 0) or 0) >= 2000
                                   and not _all_loopback(config)),
        message=("a directory list of 2000+ entries against a remote host is slow and "
                 "noisy; the curated list is usually enough"),
    ),
    Rule(
        name="render-without-slots",
        when=lambda config, caps: (bool(getattr(config, "render", False))
                                   and int(getattr(config, "render_concurrency", 1) or 0) <= 0),
        message=("--render is on but render_concurrency is 0; no page will be rendered "
                 "and DOM checks will see raw HTML"),
    ),
    Rule(
        name="autoscale-without-rate",
        when=lambda config, caps: (bool(getattr(config, "autoscale_growth", False))
                                   and float(getattr(config, "rate", 0) or 0) == 0),
        message=("--autoscale with rate=0 has no ceiling to scale against; the growth "
                 "cap will never bind"),
    ),
    Rule(
        name="gating-off-full-profile",
        when=lambda config, caps: (not getattr(config, "catalogue_gate", True)
                                   and str(getattr(config, "profile", "")) == "full"),
        message=("catalogue gating is off with the full profile: expect up to ~8,000 "
                 "catalogue probes per target"),
    ),
)


def check(config, caps: dict[str, bool]) -> Report:
    """Run every rule once. Each matching rule contributes one sentence."""
    blockers: list[str] = []
    warnings: list[str] = []
    for rule in RULES:
        try:
            matched = rule.when(config, caps)
        except Exception:  # noqa: BLE001 - a broken predicate must not stop a scan
            continue
        if not matched:
            continue
        (blockers if rule.blocker else warnings).append(rule.message)
    return Report(blockers=blockers, warnings=warnings)


def describe() -> list[dict]:
    """The table itself, for review: which rules exist and which of them block."""
    return [{"name": rule.name, "blocker": rule.blocker, "message": rule.message}
            for rule in RULES]
