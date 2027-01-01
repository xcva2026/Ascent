"""GraphQL endpoint discovery and introspection exposure.

Introspection being enabled is not a vulnerability, and calling it one is why
scanners get ignored. It is reported as a *low* finding because it discloses
the entire schema - every query, mutation, field and deprecated argument - which
is precisely the map an attacker would otherwise have to brute force.
"""

from __future__ import annotations

import json
from typing import Iterable

from lowhunt.checks.base import CheckContext, CheckMeta, TargetCheck, register
from lowhunt.models import Confidence, Evidence, Finding, Severity, Target

_CANDIDATES = (
    "/graphql",
    "/graphiql",
    "/api/graphql",
    "/v1/graphql",
    "/gql",
    "/query",
)

_QUERY = {"query": "{__schema{queryType{name} mutationType{name} types{name kind}}}"}


@register
class GraphqlIntrospectionCheck(TargetCheck):
    meta = CheckMeta(
        id="LH-GQL-001",
        name="GraphQL introspection enabled",
        severity=Severity.LOW,
        summary=(
            "A GraphQL endpoint answers an introspection query with the full schema. "
            "Every type, field, argument and mutation is enumerated, including "
            "deprecated fields that are frequently left with weaker authorization "
            "than their replacements."
        ),
        remediation=(
            "Disable introspection in production (Apollo: `introspection: false`; "
            "graphql-java: `GraphQLSchema` with `NoIntrospectionGraphqlFieldVisibility`). "
            "If tooling needs it, gate it behind authentication."
        ),
        cwe=("CWE-200",),
        owasp=("A05:2021",),
        tags=("graphql", "disclosure"),
        cost=6,
    )

    async def run(self, ctx: CheckContext, subject: Target) -> Iterable[Finding]:
        for path in _CANDIDATES:
            url = ctx.url(path)
            snap = await ctx.post(
                url,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                data=json.dumps(_QUERY),
                cache=False,
            )
            if snap is None or snap.error:
                continue
            if snap.status not in (200, 400):
                continue
            payload = snap.json()
            if not isinstance(payload, dict):
                continue
            data = payload.get("data")
            if not isinstance(data, dict) or "__schema" not in data:
                # errors-only response means the endpoint exists but refused
                errors = payload.get("errors")
                if isinstance(errors, list) and errors and "introspection" in json.dumps(errors).lower():
                    return [self.finding(
                        url=url,
                        summary="GraphQL endpoint disabled introspection but leaked a hint that it exists.",
                        severity=Severity.INFO,
                        confidence=Confidence.FIRM,
                        evidence=Evidence(
                            request=snap.request.render(),
                            response=snap.render_response(400),
                        ),
                        slot="graphql-refused",
                        title="GraphQL endpoint present, introspection refused",
                    )]
                continue

            schema = data.get("__schema") or {}
            types = schema.get("types") or []
            named = [t.get("name") for t in types if isinstance(t, dict) and t.get("name")]
            mutations = (schema.get("mutationType") or {}) or {}
            return [self.finding(
                url=url,
                summary=(
                    f"Introspection returned {len(named)} types"
                    + (f" and enabled mutations on `{mutations.get('name')}`"
                       if mutations.get("name") else "")
                    + "."
                ),
                confidence=Confidence.CONFIRMED,
                evidence=Evidence(
                    request=snap.request.render(),
                    response=snap.render_response(700),
                    matched=tuple(named[:15]),
                    note="The schema is fully enumerable without authentication.",
                ),
                slot="graphql-introspection",
            )]
        return []
