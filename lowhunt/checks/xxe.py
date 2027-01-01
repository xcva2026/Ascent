'''XML external entity injection, proven by a callback.

The payload asks the parser to fetch a listener on loopback. A finding appears only
when that listener receives the token - an error message or a 500 says nothing, and
claiming XXE from one is how scanners get muted.

The probe sends a request body, which is write-shaped, so it runs only with
--aggressive, alongside the PUT/DELETE probes. Without that flag this check returns
immediately and the report is unchanged.
'''

from __future__ import annotations

from typing import Iterable

from lowhunt import xxe
from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.checks.ssrf import _Listener
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target


@register
class XmlExternalEntityCheck(TargetCheck):
    meta = CheckMeta(
        id='LH-XXE-001',
        name='XML external entity resolved by the parser',
        severity=Severity.HIGH,
        summary=(
            'An XML body declaring an external entity caused the server to fetch the '
            'URL inside that entity. The parser resolves external entities, which means '
            'it can read local files and reach internal services on behalf of the caller.'
        ),
        remediation=(
            'Disable DOCTYPE declarations and external entities in the parser '
            '(defusedxml, or the equivalent feature flags), and refuse XML input that '
            'carries a DOCTYPE at all.'
        ),
        cwe=('CWE-611',),
        owasp=('A05:2021',),
        tags=('xxe', 'injection', 'xml'),
        cost=3,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        if not getattr(ctx.config, 'aggressive', False):
            return []
        token = ctx.fresh_token('xxe')
        with _Listener() as listener:
            callback = 'http://127.0.0.1:%d/%s' % (listener.port, token)
            for payload in xxe.payloads(callback):
                snap = await ctx.request(
                    'POST', subject.root, data=payload.body,
                    headers={'Content-Type': xxe.CONTENT_TYPE}, cache=False,
                )
                if snap is None or snap.error:
                    continue
                proven, reason = xxe.verdict(listener.hits, token)
                if not proven:
                    continue
                return [self.finding(
                    url=subject.root,
                    summary=(
                        'A POSTed XML body (' + payload.name + ' payload) made the server '
                        'fetch the entity URL: ' + reason + '.'
                    ),
                    confidence=Confidence.CONFIRMED,
                    evidence=Evidence(
                        request=snap.request.render(),
                        response=str(snap.status),
                        matched=(payload.callback,),
                        note='listener hits: ' + ', '.join(str(h) for h in listener.hits[:3]),
                    ),
                    slot='xxe-callback:' + payload.name,
                    title='XML external entity injection',
                )]
        return []


__all__ = ['XmlExternalEntityCheck']