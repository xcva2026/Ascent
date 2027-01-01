"""Exposed operational consoles and Spring Actuator.

Two checks that share one shape: a fixed path, a content marker that only the real
product emits, and a decision about severity.

* admin consoles (server-status, phpMyAdmin, WordPress admin) -> MEDIUM: they
  usually need credentials, but the login form itself is a target and the exposure
  is real.
* Spring Actuator /env -> HIGH: it returns configuration properties, and those
  routinely include datasource passwords and cloud keys in plain text.
"""

from __future__ import annotations

import re
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

ADMIN_PROBES: tuple[tuple[str, str, str], ...] = (
    ("/server-status", "Apache server-status", r"Apache Server Status|Server Status for"),
    ("/phpmyadmin/", "phpMyAdmin login", r"phpMyAdmin|pma_username"),
    ("/wp-admin/", "WordPress admin", r"wp-login\.php|WordPress"),
    ("/admin/", "admin console", r"(?i)dashboard|sign in|password"),
    ("/debug/pprof/", "Go pprof debug endpoint", r"goroutine profile|heap profile"),
    ("/manager/html", "Tomcat manager", r"Tomcat Web Application Manager"),
    ("/druid/index.html", "Druid console", r"Druid|dataSources"),
    ("/solr/", "Solr admin", r"Solr Admin|solr-core"),
    ("/nacos/", "Nacos console", r"Nacos|namespace"),
    ("/swagger-ui.html", "Swagger UI", r"Swagger UI|swagger-ui"),
    ("/console/", "H2 / SQL console", r"H2 Console|JDBC URL"),
)

ACTUATOR_PROBES: tuple[str, ...] = ("/actuator/env", "/actuator/configprops")
ACTUATOR_MARKERS = ("propertySources", "activeProfiles", "systemEnvironment")


def _text(snapshot) -> str:
    if snapshot is None or snapshot.error or not snapshot.is_text:
        return ""
    return snapshot.text(120_000)


@register
class AdminConsoleExposureCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-INF-010",
        name="Operational console exposed",
        severity=Severity.MEDIUM,
        summary=(
            "A server-status, phpMyAdmin, WordPress admin or debug endpoint answers "
            "on the public host. Even where a login is required, the console is a "
            "credential target and its version often leaks in the response."
        ),
        remediation=(
            "Bind operational consoles to loopback or a management network, put "
            "them behind SSO, and remove debug handlers from production builds."
        ),
        cwe=("CWE-284", "CWE-668"),
        owasp=("A05:2021",),
        tags=("exposure", "admin", "debug"),
        cost=5,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        for path, label, marker in ADMIN_PROBES:
            snap = await ctx.get(subject.root + path.lstrip("/"), cache=False)
            body = _text(snap)
            if not body or not re.search(marker, body):
                continue
            if snap is not None and snap.status >= 400:
                continue
            return [self.finding(
                url=subject.root + path.lstrip("/"),
                summary=label + " answered with its real content, not a placeholder.",
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render() if snap else "",
                    response=body[:300],
                    matched=(label,),
                    note="path + product marker, both required",
                ),
                slot="admin:" + path,
                title="Operational console exposed: " + label,
            )]
        return []


@register
class ActuatorExposureCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-INF-011",
        name="Spring Actuator environment exposed",
        severity=Severity.HIGH,
        summary=(
            "The Spring Boot Actuator env endpoint is reachable. It returns the "
            "resolved application configuration, which on a typical deployment "
            "contains datasource passwords, cloud credentials and internal host "
            "names - a direct secret disclosure, not a hint."
        ),
        remediation=(
            "Set management.endpoints.web.exposure.include to health/info only, "
            "move the management port to a private interface, and rotate every "
            "credential the endpoint exposed."
        ),
        cwe=("CWE-200", "CWE-497"),
        owasp=("A01:2021", "A05:2021"),
        tags=("exposure", "secrets", "spring"),
        cost=3,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        for path in ACTUATOR_PROBES:
            snap = await ctx.get(subject.root + path.lstrip("/"), cache=False)
            body = _text(snap)
            if not body:
                continue
            hits = [marker for marker in ACTUATOR_MARKERS if marker in body]
            if len(hits) < 2:
                continue
            return [self.finding(
                url=subject.root + path.lstrip("/"),
                summary=(
                    "Actuator " + path + " returned configuration properties "
                    "(" + ", ".join(hits) + ")."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render() if snap else "",
                    response=body[:400],
                    matched=tuple(hits),
                    note="two or more Actuator structure markers",
                ),
                slot="actuator:" + path,
                title="Actuator environment endpoint exposed",
            )]
        return []


__all__ = ["ActuatorExposureCheck", "AdminConsoleExposureCheck"]
