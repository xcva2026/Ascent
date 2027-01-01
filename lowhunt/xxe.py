'''XML external entity: the payload, the callback, and the verdict.

An XXE finding is a callback, exactly like SSRF: the payload declares an external
entity that points at a listener, and the finding is real only when the listener
receives a request bearing the token. Nothing here is inferred from an error message.

Sending an XML body is a write-shaped request, so the check that uses this module
sits behind --aggressive, like the other state-changing probes. The detector itself
is policy-free: it builds payloads, takes a callable that posts them, and reads the
listener.
'''

from __future__ import annotations

from dataclasses import dataclass

#: the two payload shapes worth trying: a classic SYSTEM entity, and the same entity
#: inside an attribute value, which survives parsers that ignore top-level entities
TEMPLATE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<!DOCTYPE root [<!ENTITY xxe SYSTEM "{callback}">]>'
    '<root><probe>&xxe;</probe></root>'
)

TEMPLATE_ATTRIBUTE = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<!DOCTYPE root [<!ENTITY xxe SYSTEM "{callback}">]>'
    '<root attr="&xxe;"/>'
)

CONTENT_TYPE = "application/xml"


@dataclass(frozen=True, slots=True)
class Payload:
    '''One XML body plus the callback it asks the parser to fetch.'''

    name: str
    body: str
    callback: str


def payloads(callback: str) -> tuple[Payload, ...]:
    '''Both payload shapes, in the order worth trying.'''
    if not callback:
        return ()
    return (
        Payload('entity', TEMPLATE.format(callback=callback), callback),
        Payload('attribute', TEMPLATE_ATTRIBUTE.format(callback=callback), callback),
    )


def callback_seen(hits, token: str) -> bool:
    '''True when any listener hit carries the token.

    The listener records raw request paths; matching on the token keeps an unrelated
    scan against the same port from being read as a hit.
    '''
    if not token:
        return False
    return any(token in str(hit) for hit in (hits or ()))


def verdict(hits, token: str):
    '''(proven, why) - the pair a finding should carry.'''
    if callback_seen(hits, token):
        return True, 'the listener received the entity request'
    return False, 'no callback: the parser did not resolve the external entity'


__all__ = ['CONTENT_TYPE', 'Payload', 'TEMPLATE', 'TEMPLATE_ATTRIBUTE', 'callback_seen',
           'payloads', 'verdict']