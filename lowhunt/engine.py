"""Orchestration.

Two lanes, run concurrently where it is safe to do so:

``TargetCheck`` lane
    Four to six expensive probes (TLS, sensitive paths, CORS, verbs, GraphQL,
    host header). Started immediately and gathered at the end.

``ObservationCheck`` lane
    Driven by the crawl. The engine consumes the spider as an async stream and
    keeps up to ``2 * concurrency`` page-checks in flight, so a slow page never
    stalls the crawl and a slow check never stalls the next page.

Failure isolation is total: a check that raises is counted, logged at debug
level, and skipped. A scan never dies because a plugin met a response shape it
did not expect - it reports the rest of the findings and notes the error.
"""

from __future__ import annotations

import asyncio
import pathlib
import datetime as dt
import time
from typing import Callable, Iterable, Sequence

from lowhunt import __version__, auth
from lowhunt.checks.base import BaseCheck, CheckContext, ObservationCheck, TargetCheck
from lowhunt.config import ScanConfig
from lowhunt.budget import BudgetLedger
from lowhunt.brute import probe as brute_probe, summarise, words_for
from lowhunt.crawl import Spider
from lowhunt.gating import gate as gate_catalogue
from lowhunt.gating import gate_with_reason as gate_catalogue_with_reason
from lowhunt.idorpaths import derive as derive_idor
from lowhunt.inject import baseline_text
from lowhunt.deadline import Deadline
from lowhunt.metrics import CheckMetrics
from lowhunt.scanstate import ScanState, key_for
from lowhunt.fingerprint import TechProfile, profile as tech_profile

#: Port numbers whose service is unambiguous enough to try its native handshake.
DATASTORE_PORTS = {6379: "redis", 11211: "memcached", 9200: "elasticsearch"}


def datastore_check_services() -> frozenset[str]:
    """Services LH-DS-001 knows how to ask. One place, so the engine cannot drift."""
    return frozenset({"redis", "memcached", "elasticsearch"})
from lowhunt.posture import describe_findings as posture_describe_findings
from lowhunt.surface import Surface, harvest as surface_harvest, script_endpoints
from lowhunt.models import Finding, Observation, ScanResult, Target
from lowhunt.registry import select
from lowhunt.scope import Scope
from lowhunt.transport import Transport
from urllib.parse import urlsplit

from lowhunt.utils import LOG, quiet_connection_resets

#: External scripts read per target, and how much of each. A modern bundle is
#: routinely several megabytes; the API calls live in the first screenful, and
#: the rest of the file is a component library.
_JS_SCRIPT_LIMIT = 8
_JS_BODY_LIMIT = 400_000
#: Endpoints a bundle may add to the crawl. A generated client names hundreds;
#: twenty keeps the discovery honest without turning one script into a scan.
_JS_ENQUEUE_LIMIT = 20
_JS_ENQUEUE_DEPTH = 1
#: Directory hits worth crawling. More than this and the crawl is no longer a
#: crawl of the application; it is a crawl of the wordlist.
_BRUTE_MAX_HITS = 25

FindingHook = Callable[[Finding], None]
PageHook = Callable[[int, str, int], None]
ErrorHook = Callable[[str], None]


def apply_verdict_floors(findings: Iterable[Finding], config: ScanConfig) -> list[Finding]:
    """Keep findings at or above the confidence floor and no weaker than min_proof.

    Both floors default to "keep everything", so this is a no-op unless the
    operator (or a CI gate) asked for a narrower report.
    """
    from lowhunt.proof import PROOF_ORDER, classify

    conf_floor = config.min_confidence_enum
    kept = [f for f in findings if f.confidence.value >= conf_floor.value]
    ceiling = PROOF_ORDER.index(config.min_proof_enum)
    return [f for f in kept if PROOF_ORDER.index(classify(f)) <= ceiling]


class ScanEngine:
    """Runs one target at a time. Reusable across targets; cheap to construct."""

    def __init__(
        self,
        config: ScanConfig,
        *,
        checks: Sequence[BaseCheck] | None = None,
        on_finding: FindingHook | None = None,
        on_page: PageHook | None = None,
        on_error: ErrorHook | None = None,
        budget: "BudgetLedger | None" = None,
    ) -> None:
        self.config = config
        #: one ledger per batch; None means "this engine owns its own budget"
        self.budget = budget
        #: per-check cost, filled by both lanes and copied into the result
        self.metrics = CheckMetrics()
        self.checks = list(checks) if checks is not None else select(config)
        self._target_checks = [c for c in self.checks if isinstance(c, TargetCheck)]
        self._page_checks = [c for c in self.checks if isinstance(c, ObservationCheck)]
        self.on_finding = on_finding
        self.on_page = on_page
        self.on_error = on_error
        self._pages_seen = 0
        #: replaced per target in _open_scan; a plain attribute so a scan that is
        #: never started still answers _deadline.expired honestly
        self._deadline = Deadline.none()
        #: resume state, set in _open_scan only when config.resume is on
        self._state: ScanState | None = None

    # ------------------------------------------------------------------ #

    @property
    def check_count(self) -> int:
        return len(self.checks)

    def describe(self) -> str:
        return (
            f"{len(self._page_checks)} page check(s), "
            f"{len(self._target_checks)} target check(s)"
        )

    # ------------------------------------------------------------------ #

    def _spill(self, finding) -> None:
        """Mirror one finding to JSONL when --findings-jsonl asked for it.

        Opened lazily and flushed per record, so a scan killed halfway still leaves
        a readable prefix. The in-memory list stays: the report layer sorts it, and
        streaming that too would be a bigger change than this one.
        """
        if not getattr(self.config, "findings_path", ""):
            return
        from lowhunt import findingsstore

        store = getattr(self, "_store", None)
        if store is None:
            store = findingsstore.open_store(self.config.findings_path)
            self._store = store
        store.add(finding)

    async def scan(self, target_url: str) -> ScanResult:
        target = Target.parse(target_url)
        return await self.scan_target(target)

    async def scan_target(self, target: Target) -> ScanResult:
        """Scan one target: set up, run both lanes, then finish the result."""
        quiet_connection_resets()
        clock = time.perf_counter()
        ctx, result, tech, surface = await self._open_scan(target)
        try:
            # Crawl first, then probe - in that order, deliberately.
            #
            # The rate bucket is global, so running the lanes in parallel buys no
            # wall-clock time: the same requests leave at the same pace. What it
            # does buy is starvation. A full profile enqueues ~600 catalogue
            # probes immediately, the crawl's root fetch lands behind them, and on
            # a real host that answered slowly the crawl came back empty - the
            # scan then reported "0 pages, no findings" as if the site were clean.
            # Page coverage is the part a reader assumes happened, so it goes
            # first and finishes before the probes start.
            # Hold back what the target lane needs. Without this the page lane's
            # catalogue probes spend the whole request budget and every target
            # check (sensitive files, server-status, git, dumps) silently returns
            # nothing - a hole in the report, not a slow scan.
            wanted = sum(c.meta.cost for c in self._target_checks)
            # Half the remaining budget at most: reserving everything turned a
            # small allowance into "0 pages crawled", which is a worse failure
            # than the starvation it was meant to fix.
            ctx.transport.reserve(min(wanted, max(0, ctx.transport.budget_left // 2)))
            page_findings = await self._run_page_checks(ctx, target, result, tech, surface)
            ctx.transport.release()
            # Give the target checks the stack as data, not as a side effect: a check
            # that wants "nginx/1.24.0" should not have to guess where it is kept.
            ctx.scratch_set("tech.names", tuple(getattr(tech, "names", ()) or ()))
            target_findings = await self._run_target_checks(ctx, target, result, tech)
            # Hand the responses the probe lane already fetched to the zero-cost
            # observation rules. The probe lane runs last, so this pass is the
            # only place those responses are ever seen.
            reused_findings = await self._run_reused_observations(ctx, result)
        finally:
            await ctx.transport.aclose()
        return self._finish(result, ctx.transport, tech, surface, clock,
                            target_findings + page_findings + reused_findings)

    async def _open_scan(
        self, target: Target
    ) -> tuple[CheckContext, ScanResult, "TechProfile", "Surface"]:
        """Scope, result, transport, context, and the login replay."""
        scope = Scope.from_target(
            target,
            allow_subdomains=self.config.crawl_subdomains,
            extra_hosts=self.config.extra_hosts,
            exclude_patterns=self.config.exclude_patterns,
        )
        result = ScanResult(
            target=target,
            started_at=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            version=__version__,
        )
        self._deadline = Deadline(getattr(self.config, "deadline", 0.0) or None)
        self._state = self._load_state(target)
        # The transport is a seam, not a global: "--transport go" swaps in the
        # sidecar and everything above it (crawl, checks, auth) is unchanged.
        if (getattr(self.config, "transport", "py") or "py").lower() == "go":
            from lowhunt.gotransport import GoTransport

            transport = GoTransport(self.config, target.host)
        else:
            transport = Transport(self.config, target.host, shared=self.budget)
        await transport.start()
        ctx = CheckContext(self.config, transport, target, scope)
        await self._replay_login(ctx, target, result)
        self._pages_seen = 0
        LOG.info("scanning %s  (%s)", target.url, scope.describe())
        LOG.debug("lane: %s", self.describe())
        return ctx, result, TechProfile(), Surface()

    async def _replay_login(
        self, ctx: CheckContext, target: Target, result: ScanResult
    ) -> None:
        """Log in once, before the crawl, so page checks see the session."""
        from lowhunt import auth as auth_module

        try:
            configured = auth_module.settings(self.config)
        except Exception as exc:
            result.errors.append("auth config rejected: " + str(exc))
            return
        if not configured:
            return
        login_result = await auth_module.login(ctx.transport, self.config, target)
        result.auth = login_result.as_dict()
        ctx.scratch_set("auth.ok", login_result.ok)
        if login_result.ok:
            LOG.info("logged in: %s (%s)", login_result.url, login_result.detail)
            return
        message = "login failed: " + login_result.detail
        LOG.warning(message)
        result.errors.append(message)

    def _finish(
        self,
        result: ScanResult,
        transport: Transport,
        tech: "TechProfile",
        surface: "Surface",
        clock: float,
        findings: list[Finding],
    ) -> ScanResult:
        """Dedupe, apply the severity floor, and fill in every counter."""
        result.findings = findings
        result.metrics = self.metrics.as_dict()
        stored = result.dedupe()
        if stored:
            LOG.debug("deduplicated %d finding(s)", stored)

        # capture the error tally before the transport stats replace the object
        check_errors = result.stats.check_errors
        skipped_deadline = result.stats.skipped_deadline
        skipped_resume = result.stats.skipped_resume
        skipped_catalogue = result.stats.skipped_catalogue

        floor = self.config.min_severity_enum
        before = len(result.findings)
        result.findings = [f for f in result.findings if f.severity.value >= floor.value]
        if before != len(result.findings):
            LOG.debug("dropped %d finding(s) below %s", before - len(result.findings),
                      floor.label)

        # Confidence and proof floors are opt-in (their defaults keep everything).
        # They exist for CI: `--min-confidence confirmed` leaves only the findings
        # the response itself proves, without changing which checks run.
        before = len(result.findings)
        result.findings = apply_verdict_floors(result.findings, self.config)
        if before != len(result.findings):
            LOG.debug("dropped %d finding(s) below confidence/proof floor",
                      before - len(result.findings))

        result.stats = transport.stats
        # ``_run_target_checks`` counts into ``result.stats`` before the transport
        # stats replace it, so carry the tally across instead of losing it.
        result.stats.check_errors = check_errors
        # Same trap for the two "work we chose not to do" counters: they are
        # incremented while the batch runs, and the line above replaces the
        # object they live on. A report that says "0 skipped" while the log says
        # "resume skip: ..." is worse than no counter at all.
        result.stats.skipped_deadline = skipped_deadline
        result.stats.skipped_resume = skipped_resume
        result.stats.skipped_catalogue = skipped_catalogue
        result.stats.catalogue_gate_reason = getattr(self, "_gate_reason", "")
        # Same trap again: the counters above are local until the stats object is
        # replaced by the transport's, so carry them across here.
        result.stats.ports_open = getattr(self, "_ports_open", 0)
        result.stats.port_entrypoints = getattr(self, "_port_entrypoints", 0)
        result.stats.datastores_exposed = getattr(self, "_datastores_exposed", 0)
        result.stats.pages = self._pages_seen
        # Target checks run once per target, page checks once per page; the old
        # formula multiplied both lanes by the page count and over-reported.
        result.stats.checks_run = (
            len(self._page_checks) * max(1, self._pages_seen)
            + len(self._target_checks)
            - result.stats.skipped_catalogue
        )
        result.stats.elapsed_s = round(time.perf_counter() - clock, 2)
        result.finished_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        result.tech = tech.as_tuple()
        # D7: carry earlier human decisions into this report instead of reporting the
        # same false positives again. Marked findings are tagged, never removed.
        if getattr(self.config, "feedback_db", ""):
            try:
                from lowhunt.feedback import Feedback

                feedback = Feedback(self.config.feedback_db)
                try:
                    hits = feedback.annotate(result.findings)
                finally:
                    feedback.close()
                if hits:
                    result.stats.feedback_matched = hits
                    LOG.info("feedback: %d finding(s) carry an earlier decision", hits)
            except Exception as error:  # noqa: BLE001 - memory is optional
                LOG.debug("feedback unavailable: %s", error)
        result.surface = surface.as_dict()
        posture = posture_describe_findings(result.findings)
        result.grade = str(posture["grade"])
        result.score = float(posture["score"])

        # A scan that ran out of requests looks clean, and the checks that noticed
        # are exactly the quiet ones (COR-001 returns early when budget_left < 2).
        # Say it in the report, the same way a spent deadline is reported.
        ceiling = int(getattr(self.config, "max_requests", 0) or 0)
        if ceiling and result.stats.requests >= ceiling:
            message = (
                "request ceiling reached (%d): checks that needed more requests "
                "did not run" % ceiling
            )
            LOG.warning(message)
            if not any("request ceiling" in item for item in result.errors):
                result.errors.append(message)

        if self.config.har_path:
            from lowhunt import har as har_module

            exchanges = transport.har_exchanges()
            if exchanges:
                har_module.write(self.config.har_path, exchanges)
                LOG.info("har written to %s (%d exchanges)",
                         self.config.har_path, len(exchanges))

        result.findings.sort(key=lambda f: f.sort_key())
        LOG.info(
            "done in %.1fs: %d request(s), %d finding(s)",
            result.stats.elapsed_s,
            result.stats.requests,
            len(result.findings),
        )
        # How loud was this? Said at the moment it happens, not when somebody
        # remembers to run footprint on the file afterwards.
        from lowhunt import footprint as footprint_module

        measured = footprint_module.measure({
            "stats": result.stats.as_dict(),
            "findings": result.findings,
        })
        for line in footprint_module.verdict(
                measured,
                page_threshold=getattr(self.config, "noise_requests_per_page", None),
                rps_threshold=getattr(self.config, "noise_requests_per_second", None)):
            LOG.info("footprint: %s", line)
        return result


    # ------------------------------------------------------------------ #
    # Lane 1: target checks
    # ------------------------------------------------------------------ #

    async def _planned_order(self, selected, tech, result):
        """Reorder the checks a model thinks will fire first. Nothing else changes."""
        from lowhunt import plan as plan_mod

        surface = getattr(getattr(self, "_lane", None), "surface", None)
        summary = {
            "tech": list(tech.as_tuple()) if hasattr(tech, "as_tuple") else list(tech or ()),
            "pages": self._pages_seen,
            "forms": len(getattr(surface, "forms", ()) or ()),
            "params": sorted(getattr(surface, "params", set()) or set()),
            "endpoints": sorted(list(getattr(surface, "endpoints", {}) or {})),
        }
        # Short list first: a model choosing from four hundred ids picks at random,
        # which is exactly what happened before this layer existed.
        from lowhunt import perceive as perceive_mod

        everything = [check.meta.id for check in selected]
        curated = perceive_mod.for_surface(summary, everything)
        available = curated.ids()
        if not available:
            return list(selected)
        first, digest = plan_mod.priorities(summary, available, model="qwen2.5:7b")
        if not first:
            return list(selected)
        LOG.debug("ai plan: %s first (prompt %s)", ", ".join(first), digest)
        return plan_mod.apply_order(selected, first)

    async def _run_target_checks(
        self, ctx: CheckContext, target: Target, result: ScanResult, tech=None
    ) -> list[Finding]:
        if not self._target_checks:
            return []
        findings: list[Finding] = []

        # Bounded: scheduling 8k checks in one gather meant every coroutine
        # passed the deadline check before it expired, so --deadline never cut
        # anything. Inside the gate the check happens when the slot is granted,
        # which is also what keeps in-flight memory flat.
        gate = asyncio.Semaphore(max(1, int(getattr(self.config, "concurrency", 32) or 32)))

        async def run_one(check: BaseCheck) -> None:
            async with gate:
                await _run_one_inner(check)

        async def _run_one_inner(check: BaseCheck) -> None:
            if self._state is not None and self._state.is_done(check.id):
                result.stats.skipped_resume += 1
                LOG.debug("resume skip: %s", check.id)
                return
            if self._deadline.expired:
                # The budget ran out while this batch was being scheduled. Skipping
                # is honest; starting and abandoning a probe is not.
                self._note_deadline_skip(result, check)
                return
            started = time.perf_counter()
            counter, token = ctx.transport.begin_attribution()
            try:
                produced = await check.run(ctx, target)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                msg = f"{check.id} failed: {type(exc).__name__}: {exc}"
                LOG.debug(msg)
                result.stats.check_errors += 1
                result.errors.append(msg)
                if self.on_error:
                    self.on_error(msg)
                return
            finally:
                ctx.transport.end_attribution(token)
            if self._state is not None:
                # Only a check that returned without raising counts as done: an
                # exception means we do not know the answer yet.
                self._state.mark(check.id)
            self.metrics.record(
                check.id,
                requests=counter[0],
                seconds=time.perf_counter() - started,
                findings=len(produced or ()),
            )
            for finding in produced or ():
                findings.append(finding)
                self._spill(finding)
                if self.on_finding:
                    self.on_finding(finding)

        # Fingerprint gating: a Django app does not need 8k probes for ColdFusion
        # consoles. The stack is known by now (the page lane detected it), so the
        # catalogue can be cut before the requests, not after they 404.
        selected = self._target_checks
        if getattr(self.config, "catalogue_gate", True):
            names = tech.as_tuple() if hasattr(tech, "as_tuple") else tuple(tech or ())
            selected, dropped, why = gate_catalogue_with_reason(self._target_checks, names)
            self._gate_reason = why
            if dropped:
                result.stats.skipped_catalogue = dropped
                LOG.debug("catalogue gate: %s", why)
        else:
            self._gate_reason = "gating disabled by --no-catalogue-gate"

        if getattr(self.config, "ai_plan", False) and selected:
            selected = await self._planned_order(selected, tech, result)

        # target checks run concurrently; the transport already enforces the
        # rate limit, so no extra gate is needed here
        await asyncio.gather(*(run_one(c) for c in selected))
        if self._state is not None and self._state.save():
            LOG.debug("resume state saved: %d check(s)", len(self._state))
        return findings

    async def _run_reused_observations(
        self, ctx: CheckContext, result: ScanResult
    ) -> list[Finding]:
        """Run page checks over responses that other checks already fetched.

        Some observation rules read a response shape the crawler never produces.
        The forged-Origin probes are the clearest case: the page lane never sends
        an Origin header, so a rule that inspects Access-Control-Allow-Origin was
        structurally unreachable on a real scan. Publishing those responses and
        re-running the *zero-cost* page checks over them closes the gap without
        spending a single request - which is why the filter is cost == 0 and not
        "a few cheap ones": free rules must stay free.
        """
        lane = getattr(self, "_lane", None)
        published = ctx.scratch_get("observations.reusable", ()) or ()
        LOG.debug("reusable observations: %d published (%s)", len(published),
                  ", ".join(url for url, _snap in list(published)[:4]))
        if lane is None or not published:
            return []
        checks = [check for check in self._page_checks if check.meta.cost == 0]
        if not checks:
            return []
        before = len(lane.findings)
        for url, snap in list(published)[:4]:
            await lane.one_observation(Observation(url=url, snapshot=snap), checks)
        return lane.findings[before:]

    # ------------------------------------------------------------------ #
    # Lane 2: crawl + page checks
    # ------------------------------------------------------------------ #

    def _note_deadline_skip(self, result: ScanResult, check: BaseCheck) -> None:
        """Count one skipped check, and say so once in the report.

        The count lives in stats; the human-readable line appears the first time
        it happens, because a 600-checks-long list of "skipped" is noise.
        """
        result.stats.skipped_deadline += 1
        if not any("deadline reached" in item for item in result.errors):
            message = "deadline reached: remaining checks were not started"
            LOG.warning(message)
            result.errors.append(message)
        LOG.debug("deadline skip: %s", check.id)

    async def _run_page_checks(
        self,
        ctx: CheckContext,
        target: Target,
        result: ScanResult,
        tech: TechProfile,
        surface: Surface,
    ) -> list[Finding]:
        """Crawl, then run page checks as pages arrive. See _PageLane."""
        # Rendering is per target: the budget is pages-per-target, and a renderer
        # shared across targets would spend one site's budget on another.
        renderer = None
        if getattr(self.config, "render", False):
            from lowhunt.render import Renderer

            renderer = Renderer(
                browser=getattr(self.config, "render_browser", "") or "",
                budget=int(getattr(self.config, "render_max", 20) or 0),
                timeout=float(getattr(self.config, "render_timeout", 25.0) or 25.0),
                insecure=not getattr(self.config, "verify_tls", True),
                proxy=getattr(self.config, "proxy", None) or "",
                limit=int(getattr(self.config, "render_concurrency", 2) or 2),
                cookies=self._session_cookies(ctx.transport),
            )
            if not renderer.available:
                LOG.warning("--render: no browser found, falling back to raw HTML")
                renderer = None
        # T6: before crawling, find out whether this host serves web on a port the
        # target URL never mentioned. Every extra entrypoint is crawled normally.
        port_extra: list[str] = []
        self._ports_open = 0
        self._port_entrypoints = 0
        self._datastores_exposed = 0
        if getattr(self.config, "port_scan", False):
            try:
                from lowhunt import ports as portscan

                probes = await portscan.scan(
                    target.host,
                    portscan.parse_ports(getattr(self.config, "port_list", "") or ""),
                    timeout=float(getattr(self.config, "port_timeout", 1.5) or 1.5))
                port_extra = portscan.entrypoints(target.host, probes)
                # A port number is not a finding. Ask the service itself - once.
                from lowhunt.checks import datastore as datastore_check

                for probe in probes:
                    service = probe.service or DATASTORE_PORTS.get(probe.port, "")
                    if service not in datastore_check_services():
                        continue
                    finding = await datastore_check.probe_finding(
                        target.host, probe.port, service)
                    if finding is not None:
                        result.findings.append(finding)
                        self._datastores_exposed += 1
                self._ports_open = len(probes)
                self._port_entrypoints = len(port_extra)
                if port_extra:
                    LOG.info("port scan: %d open, %d extra web entrypoint(s)",
                             len(probes), len(port_extra))
            except Exception as error:  # noqa: BLE001 - a probe must not stop the scan
                LOG.debug("port scan skipped: %s", error)

        if getattr(self.config, "rotate_identity", False):
            # Per target, not per request: a session that changes User-Agent mid-crawl
            # is a louder signal than a fixed one.
            applied = ctx.transport.apply_identity(target.host)
            LOG.debug("identity: %s", applied.get("User-Agent"))

        spider = Spider(
            self.config, ctx.transport, ctx.scope,
            seed_urls=dict.fromkeys(self._seed_urls(
                target, list(self._auth_seeds(target)) + port_extra)),
            renderer=renderer,
        )
        lane = _PageLane(self, ctx, target, result, tech, surface)
        # Kept for the reused-response pass: page checks must run through the
        # same lane so findings, hooks and counters stay in one place.
        self._lane = lane
        try:
            return await lane.run(spider)
        finally:
            lane.report_health(spider)

    def _load_state(self, target: Target) -> "ScanState | None":
        """Per-target progress file, or None when neither flag asks for one.

        ``--resume`` both loads and skips; an explicit ``--state-dir`` records what
        this run completed without skipping anything. Without that second half the
        feature could only ever work if the *first* run already passed --resume -
        so an interrupted scan had nothing to resume from, which is exactly the
        case the flag exists for.
        """
        resume = bool(getattr(self.config, "resume", False))
        if not resume and not getattr(self.config, "state_enabled", False):
            return None
        directory = getattr(self.config, "state_dir", None) or "reports/.state"
        directory = directory or "reports/.state"
        key = key_for(target.host, target.port)
        if not resume:
            # Record, do not skip: a fresh state that still knows its own path.
            return ScanState(pathlib.Path(directory) / key)
        state = ScanState.load(directory, key)
        if len(state):
            LOG.info("resuming %s: %d check(s) already done", target.host, len(state))
        return state

    def _auth_seeds(self, target: Target) -> list[str]:
        """Paths worth crawling only because we are logged in.

        Without this the crawl starts at the anonymous home page and every
        behind-the-login page is unreachable - the session is attached to the
        checks, but the spider never asks for the pages that need it. Paths come
        from auth.protected_paths, which is also what LH-AUT-001 compares.
        """
        try:
            configured = auth.settings(self.config)
        except Exception:  # noqa: S110 - a bad auth block is reported elsewhere
            return []
        paths = configured.get("protected_paths") or []
        return [str(path) for path in paths if str(path).strip()]

    def _session_cookies(self, transport) -> dict:
        """What the browser should carry: the configured jar plus whatever login won.

        The transport keeps the session in its httpx jar after a login replay; the
        renderer is a separate process and needs a copy. Without this, --render on a
        logged-in SPA renders the anonymous view (MEMORY 66.3).
        """
        jar = dict(getattr(self.config, "cookies", {}) or {})
        client = getattr(transport, "_client", None)
        cookies = getattr(client, "cookies", None)
        if cookies is not None:
            try:
                for key in list(cookies.keys()):
                    value = cookies.get(key)
                    if value is not None:
                        jar[key] = value
            except Exception:  # noqa: S110 - a jar that refuses to be read is not fatal
                pass
        return {str(k): str(v) for k, v in jar.items() if v is not None}

    @staticmethod
    def _seed_urls(target: Target, extra: Iterable[str] = ()) -> list[str]:
        """Where the crawl starts: the target URL, the site root, then extras.

        Extras are usually login-only paths. They are normalised to absolute URLs
        and de-duplicated, because Spider keys its queue on the URL string and a
        relative seed would be fetched as-is (and 404).
        """
        # A seed that carries a query string comes first: it is the only URL that
        # reaches the parameter the operator asked about, and the canonical
        # target.url cannot express it.
        seeds = [seed for seed in getattr(target, "seeds", ()) if seed]
        if target.url not in seeds:
            seeds.append(target.url)
        if target.root != target.url and target.root not in seeds:
            seeds.append(target.root)
        for raw in extra:
            value = str(raw).strip()
            if not value:
                continue
            if value.startswith(("http://", "https://")):
                seeds.append(value)
            elif value.startswith("/"):
                seeds.append(target.origin + value)
            else:
                seeds.append(target.origin + "/" + value)
        return list(dict.fromkeys(seeds))


class _DeadlineLane:
    """Stand-in for a check when the deadline, not a check, stopped the scan."""

    id = "crawl-lane"


_DEADLINE_LANE = _DeadlineLane()


class _PageLane:
    """One target's crawl lane: consume pages, cap in-flight work, run checks.

    Split out of ScanEngine so each step - observe, schedule, run, report - can
    be read on its own. The lane owns per-scan counters (pages seen, profiled
    pages) that used to be locals inside a hundred-line method.
    """

    def __init__(self, engine, ctx, target, result, tech, surface) -> None:
        self.engine = engine
        self.ctx = ctx
        self.target = target
        self.result = result
        self.tech = tech
        self.surface = surface
        self.findings: list[Finding] = []
        self.tasks: list[asyncio.Task] = []
        self.lock = asyncio.Lock()
        self.profiled = 0
        self.inflight_cap = max(2, engine.config.concurrency * 2)
        self.scripts_seen: set[str] = set()
        self.enqueued = 0
        self.bruted = False

    async def run(self, spider: Spider) -> list[Finding]:
        async for obs in spider.crawl():
            if self.engine._deadline.expired:
                self.engine._note_deadline_skip(self.result, _DEADLINE_LANE)
                break
            if self.ctx.transport.unreachable:
                _note_unreachable(self.ctx.transport, self.result)
                break
            self.engine._pages_seen += 1
            self._observe(obs)
            await self._harvest_scripts(spider)
            await self._brute_once(spider, obs)
            await self._schedule(obs)
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)
        # Publish the API-ish endpoints the crawl discovered: the target lane runs
        # after this one, and several rules (CORS first) are only meaningful when
        # they hit an API rather than the home page.
        api_paths = [path for path in self.surface.endpoints
                     if path.startswith(("/api", "/rest", "/graphql", "/v1", "/v2"))]
        self.ctx.scratch_set("endpoints.api", tuple(api_paths[:3]))
        # Resource-shaped paths, so the cross-identity check can run on a site nobody
        # has hand-listed. Guessing here costs one request each, not a wrong finding:
        # the check still needs two identities to disagree about the bytes.
        self.ctx.scratch_set("endpoints.idor",
                             tuple(derive_idor(self.surface.endpoints)))
        return self.findings

    async def _brute_once(self, spider, obs: Observation) -> None:
        """Probe a bounded slice of the directory wordlist, once per target.

        Runs after the first page so the catch-all body is known: without a
        baseline every soft-200 path looks like a hit. Discovered paths are
        enqueued, so the crawl treats them like any other page and the injection
        checks get a chance at whatever they expose.
        """
        config = self.engine.config
        limit = int(getattr(config, "dir_brute", 0) or 0)
        if self.bruted or limit <= 0:
            return
        self.bruted = True
        words = words_for(limit)
        if not words:
            return
        baseline = baseline_text(obs.snapshot)
        hits = await brute_probe(self.ctx.transport, self.target, words,
                                 baseline=baseline,
                                 max_hits=_BRUTE_MAX_HITS)
        if not hits:
            return
        LOG.debug("directory probe: %d hit(s) - %s", len(hits), summarise(hits))
        for url, status in hits:
            self.surface.add(url, "brute")
            spider.enqueue(url, 1)

    async def _harvest_scripts(self, spider) -> None:
        """Read the same-origin scripts the pages referenced, and nothing else.

        A single-page application keeps every API call in one bundle; the crawler
        sees a page of markup and no links, so without this the inventory of a
        modern site is the home page and its assets. Bounded hard: eight files,
        the first 400 KB of each, because a 5 MB vendor bundle is not attack
        surface and downloading it costs more than it returns.
        """
        for path in sorted(self.surface.js_files):
            if len(self.scripts_seen) >= _JS_SCRIPT_LIMIT:
                return
            if path in self.scripts_seen:
                continue
            if self.ctx.budget_left <= 2:
                return
            self.scripts_seen.add(path)
            snap = await self.ctx.get(self.target.origin + path,
                                      headers={"Accept": "application/javascript,*/*"})
            if snap is None or snap.error or snap.status != 200:
                continue
            if not snap.body:
                continue
            text = snap.body[:_JS_BODY_LIMIT].decode("utf-8", "replace")
            for url, kind in script_endpoints(text, snap.request.url, self.target.origin):
                before = len(self.surface.endpoints)
                self.surface.add(url, kind)
                # A discovered endpoint is only worth recording if something later
                # fetches it; the crawl is otherwise a home page plus its assets.
                if len(self.surface.endpoints) > before and self.enqueued < _JS_ENQUEUE_LIMIT:
                    if urlsplit(url).netloc == urlsplit(self.target.origin).netloc:
                        spider.enqueue(url, _JS_ENQUEUE_DEPTH)
                        self.enqueued += 1

    def _observe(self, obs: Observation) -> None:
        """Fingerprint and inventory, from the page we already fetched."""
        # Fingerprinting runs regexes over the body, so cap it at the first few
        # HTML pages - page 50 tells you nothing new about the stack.
        if self.profiled < 10 and obs.snapshot.is_html:
            self.profiled += 1
            for name in tech_profile(obs.snapshot, obs.text).names:
                self.tech.add(name)
        surface_harvest(obs, self.target.origin, self.surface)
        if self.engine.on_page:
            self.engine.on_page(self.engine._pages_seen, obs.url, obs.status)

    async def _schedule(self, obs: Observation) -> None:
        """Queue the page checks, keeping at most 2 x concurrency in flight."""
        self.tasks.append(asyncio.create_task(self._one_page(obs)))
        if len(self.tasks) < self.inflight_cap:
            return
        done, pending = await asyncio.wait(self.tasks, return_when=asyncio.FIRST_COMPLETED)
        self.tasks = list(pending)
        for task in done:
            if task.exception():
                LOG.debug("page task error: %s", task.exception())

    async def _one_page(self, obs: Observation) -> None:
        await self.one_observation(obs)

    async def one_observation(
        self, obs: Observation, checks: Sequence[BaseCheck] | None = None
    ) -> None:
        """Run page checks against one observation; isolate failures.

        checks narrows the set for the reused-response pass, which may only run
        rules that cost nothing: those responses arrived for free.
        """
        selected = list(self.engine._page_checks) if checks is None else list(checks)
        if not selected:
            return
        produced: list[Finding] = []
        for check in selected:
            started = time.perf_counter()
            counter, token = self.ctx.transport.begin_attribution()
            try:
                got = await check.run(self.ctx, obs)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                msg = f"{check.id} failed on {obs.url}: {type(exc).__name__}: {exc}"
                LOG.debug(msg)
                async with self.lock:
                    self.result.stats.check_errors += 1
                    self.result.errors.append(msg)
                if self.engine.on_error:
                    self.engine.on_error(msg)
                continue
            finally:
                self.ctx.transport.end_attribution(token)
            self.engine.metrics.record(
                check.id,
                requests=counter[0],
                seconds=time.perf_counter() - started,
                findings=len(got or ()),
            )
            if got:
                produced.extend(got)
        if not produced:
            return
        async with self.lock:
            self.findings.extend(produced)
        for finding in produced:
            self.engine._spill(finding)
        if self.engine.on_finding:
            for finding in produced:
                self.engine.on_finding(finding)

    def report_health(self, spider: Spider) -> None:
        """Say so when the crawl produced nothing, and log what it did."""
        if self.ctx.transport.unreachable:
            _note_unreachable(self.ctx.transport, self.result)
        if self.engine._pages_seen == 0:
            # Zero pages is never a clean result: it means no page-level check
            # ever ran. Saying so is the difference between "nothing found" and
            # "nothing looked at", and only one of those is true.
            message = (
                "crawl produced no pages: page-level checks did not run "
                f"({spider.stats.fetched} fetched, {spider.stats.skipped_scope} out of scope, "
                f"{spider.stats.failed} failed)"
            )
            if message not in self.result.errors:
                LOG.warning(message)
                self.result.errors.append(message)
        LOG.debug(
            "crawl: fetched=%d queued=%d depth=%d skipped(scope=%d static=%d dupe=%d robots=%d)",
            spider.stats.fetched,
            spider.stats.queued,
            spider.stats.depth_reached,
            spider.stats.skipped_scope,
            spider.stats.skipped_static,
            spider.stats.skipped_dupe,
            spider.stats.skipped_robots,
        )

def _note_unreachable(transport: Transport, result: ScanResult) -> None:
    """Record, once, that the target never answered."""
    message = (
        "scan stopped: the target refused every connection "
        f"({transport.stats.failures} attempt(s)); check the URL, port and whether "
        "anything is listening"
    )
    if message in result.errors:
        return
    LOG.warning(message)
    result.errors.append(message)


# --------------------------------------------------------------------------- #
# Batch helper
# --------------------------------------------------------------------------- #


class _AdaptiveGate:
    """Semaphore whose limit follows observed backpressure (roadmap E5).

    asyncio.Semaphore cannot shrink, so the pool is a counter plus a condition:
    a worker waits while ``running >= limit``, and ``observe`` moves the limit
    between completions. Off unless ``--autoscale`` asked for it - a scanner that
    changes its own concurrency by default is a surprise, not a feature.
    """

    def __init__(self, limit: int, *, autoscale: bool = True,
                 ceiling: int | None = None) -> None:
        self._limit = max(1, int(limit))
        self._start = self._limit
        self._floor = 1
        # Default ceiling is the configured limit: the pool may shrink under
        # backpressure and recover, never grow past what was asked for.
        self._ceiling = max(self._ceiling_floor(), int(ceiling or self._start))
        self._running = 0
        self._cond = asyncio.Condition()
        self.autoscale = autoscale
        self.history: list[dict] = []

    def _ceiling_floor(self) -> int:
        return max(1, self._start)

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def ceiling(self) -> int:
        return self._ceiling

    async def __aenter__(self):
        async with self._cond:
            while self._running >= self._limit:
                await self._cond.wait()
            self._running += 1
        return self

    async def __aexit__(self, *exc):
        async with self._cond:
            self._running -= 1
            self._cond.notify_all()
        return False

    async def observe(self, *, requests: int, backpressure: int) -> int:
        """Move the limit from what the last target saw; returns the new limit."""
        if not self.autoscale:
            return self._limit
        from lowhunt import autoscale

        new_limit, why = autoscale.adjust(
            self._limit, requests=requests, backpressure=backpressure,
            floor=self._floor, ceiling=self._ceiling)
        self.history.append({"limit": new_limit, "why": why})
        if new_limit != self._limit:
            async with self._cond:
                self._limit = new_limit
                self._cond.notify_all()
        return new_limit

async def scan_many(
    config: ScanConfig,
    targets: Iterable[str],
    *,
    concurrency: int = 1,
    on_result: Callable[[ScanResult], None] | None = None,
) -> list[ScanResult]:
    """Scan several targets, optionally a few at a time.

    ``concurrency=1`` (the default) is the polite setting: the rate limit is
    global, so parallel targets multiply the pressure on any host they share.
    Raising it is worth it when the targets are unrelated subdomains of a large
    estate - a 200-host batch at 1.8s each is six minutes of pure waiting.

    Each target gets its own engine instance because ``ScanEngine`` keeps
    per-target page counters. The checks themselves are shared: they are
    stateless by contract, with all mutable state living in ``CheckContext``.
    """
    checks = select(config)
    # One ledger for the batch: the rate limit and the request ceiling are
    # promises about the batch, not about each target in it.
    ledger = BudgetLedger.from_config(config)
    queue = list(dict.fromkeys(targets))
    results: list[ScanResult] = []
    lock = asyncio.Lock()
    growth = bool(getattr(config, "autoscale_growth", False))
    gate = _AdaptiveGate(concurrency,
                         autoscale=bool(getattr(config, "autoscale", True)),
                         ceiling=concurrency * 2 if growth else concurrency)

    async def run_one(raw: str) -> ScanResult | None:
        async with gate:
            engine = ScanEngine(config, checks=checks, budget=ledger)
            try:
                result = await engine.scan(raw)
            except Exception as exc:
                LOG.error("target %s could not be scanned: %s", raw, exc)
                return None
            await gate.observe(requests=result.stats.requests,
                               backpressure=result.stats.backpressure)
        async with lock:
            results.append(result)
        if on_result:
            on_result(result)
        return result

    await asyncio.gather(*(run_one(raw) for raw in queue))
    # gather order is not completion order; keep the caller's ordering intent
    order = {raw: index for index, raw in enumerate(queue)}
    results.sort(key=lambda r: order.get(r.target.url, 0))
    return results


__all__ = ["FindingHook", "PageHook", "ScanEngine", "scan_many"]
