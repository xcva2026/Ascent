"""Mask credential-shaped values inside captured evidence.

The tension this module resolves is real: a report is only trustworthy if it
shows the bytes that produced the conclusion, but those bytes are often the
vulnerability itself. A `.env` finding whose evidence contains
``DB_PASSWORD=hunter2`` is a second leak shipped to everyone the report reaches -
the client, the ticket queue, the CI artefact store.

So evidence is masked **by default**, keeping enough of each value to be
recognisable during triage (``hunt****``) while removing the secret. The raw
text remains reachable for local debugging through ``--full-evidence``, which is
explicitly opt-in.

The patterns are intentionally conservative: a false mask costs a triager thirty
seconds, a missed mask costs a credential.
"""

from __future__ import annotations

import re

#: flipped by the CLI when ``--full-evidence`` is passed
ENABLED = True

#: how many leading characters of a masked value stay visible
KEEP_PREFIX = 4


def set_enabled(value: bool) -> None:
    global ENABLED
    ENABLED = bool(value)


def enabled() -> bool:
    return ENABLED


# --------------------------------------------------------------------------- #
# patterns
# --------------------------------------------------------------------------- #

_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*")

_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_OPENAI_KEY = re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")
_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.S,
)

#: `key=value`, `key: value`, `"key": "value"` where the key looks secret-bearing.
#: ``close`` absorbs the optional quote between a JSON key and its colon.
_KV = re.compile(
    r"""(?P<key>\b[a-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[-_]?key|apikey"""
    r"""|auth[-_]?key|private[-_]?key|access[-_]?key|credential|session[-_]?id"""
    r"""|sid|pwd|pin|otp|cvv)[a-z0-9_.-]*\b)"""
    r"""(?P<close>["']?)"""
    r"""(?P<sep>\s*[=:]\s*)"""
    r"""(?P<quote>["']?)"""
    r"""(?P<value>[^\s"'&,;<>]{4,})""",
    re.I,
)

#: Authorization header values that are not one of the named token formats
_AUTH_HEADER = re.compile(
    r"(?P<header>\b(?:authorization|proxy-authorization)\s*:\s*)"
    r"(?P<scheme>[A-Za-z]+ )?"
    r"(?P<value>[A-Za-z0-9._~+/=-]{8,})",
    re.I,
)

_COOKIE_HEADER = re.compile(
    r"(?P<header>\bcookie\s*:\s*)(?P<value>[^\r\n]{8,})",
    re.I,
)

_SESSION_COOKIE = re.compile(
    r"""(?P<name>\b(?:sess(?:ion)?(?:id)?|sid|auth|token|jwt|remember[a-z_]*"""
    r"""|csrf|xsrf)[a-z_]*\s*=\s*)"""
    r"""(?P<value>[^;\s]{6,})""",
    re.I,
)


def _mask(value: str, keep: int = KEEP_PREFIX) -> str:
    if len(value) <= keep:
        return "****"
    return f"{value[:keep]}****"


def _mask_cookie_line(match: re.Match) -> str:
    header = match.group("header")
    value = match.group("value")

    def one_session(cookie: re.Match) -> str:
        return f"{cookie.group('name')}{_mask(cookie.group('value'))}"

    return header + _SESSION_COOKIE.sub(one_session, value)


def mask(text: str) -> str:
    """Apply every masking rule. Pure function, order matters."""
    if not text:
        return text

    out = _PRIVATE_KEY.sub("[private key redacted]", text)
    out = _JWT.sub("[jwt redacted]", out)
    out = _AWS_KEY.sub(lambda m: _mask(m.group(0), 4), out)
    out = _GITHUB_TOKEN.sub(lambda m: _mask(m.group(0), 4), out)
    out = _SLACK_TOKEN.sub(lambda m: _mask(m.group(0), 4), out)
    out = _OPENAI_KEY.sub(lambda m: _mask(m.group(0), 3), out)

    def key_value(match: re.Match) -> str:
        value = match.group("value")
        if value.startswith(("****", "[", "<", "{")):
            return match.group(0)          # already masked or a placeholder
        return (
            f"{match.group('key')}{match.group('close')}{match.group('sep')}"
            f"{match.group('quote')}{_mask(value)}"
        )

    out = _KV.sub(key_value, out)
    out = _AUTH_HEADER.sub(
        lambda m: f"{m.group('header')}{m.group('scheme') or ''}{_mask(m.group('value'))}",
        out,
    )
    out = _COOKIE_HEADER.sub(_mask_cookie_line, out)
    return out


def redact(text: str) -> str:
    """Mask ``text`` unless the operator explicitly opted out."""
    return mask(text) if ENABLED else text


__all__ = ["ENABLED", "enabled", "mask", "redact", "set_enabled"]
