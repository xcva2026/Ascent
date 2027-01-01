"""Built-in checks.

Every module in this package is imported by :mod:`lowhunt.registry` at
start-up; the ``@register`` decorator on each class does the rest. Modules are
grouped by *what evidence they need*, which is also how you should decide where
a new check belongs:

===========================  ====================================================
module                       reads
===========================  ====================================================
``headers``                  response headers of an HTML/JSON document
``cookies``                  ``Set-Cookie`` headers
``cors``                     a probe response to a forged ``Origin``
``disclosure``               response body + classic fingerprint headers
``files``                    existence of well-known sensitive paths
``methods``                  ``Allow`` header / verb behaviour
``redirects``                ``Location`` after a tainted parameter
``xss``                      body reflection of a unique marker
``tls``                      a raw TLS handshake
``csrf``                     parsed HTML forms
``graphql``                  GraphQL introspection response
``hostheader``               reflection of an attacker-controlled ``Host``
``cache``                    cache-control semantics of sensitive documents
``mixedcontent``             absolute ``http://`` subresources on an https page
``info``                     ``robots.txt`` / ``sitemap.xml`` / directory listing
===========================  ====================================================

Adding a check: create a module, subclass :class:`~lowhunt.checks.base.ObservationCheck`
or :class:`~lowhunt.checks.base.TargetCheck`, decorate it with
:func:`~lowhunt.checks.base.register`, and give it a stable ``meta.id``.
"""

from __future__ import annotations

__all__: list[str] = []
