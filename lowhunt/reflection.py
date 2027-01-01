'''Where a reflected payload lands decides what it can do.

A marker that survives verbatim in a JSON body is not an XSS, and a marker that lands
between quotes inside a script block is one without further work. The probe in
checks/xss.py can already tell echoed from encoded; this module answers where.

Contexts, in the order the classifier checks them: comment, script, style,
url_attribute, attribute, markup, text. The classifier is pure: give it the document
and the needle, get a Reflection back. No request, no state, no guessing about the
browser.
'''

from __future__ import annotations

from dataclasses import dataclass


URL_ATTRIBUTES = ('href', 'src', 'action', 'formaction', 'data', 'poster', 'cite',
                  'background', 'longdesc', 'xlink:href')

EXECUTABLE = ('script', 'style')

#: one sentence per context, kept out of the branches so the wording is reviewable
COMMENT_REASON = 'inside an HTML comment; harmless unless the comment can be closed'
SCRIPT_STRING_REASON = 'inside a quoted string in a script block; escaping the quote ends it'
SCRIPT_CODE_REASON = 'in script code position: the payload is parsed as JavaScript'
STYLE_REASON = 'inside a style block, where CSS expressions can reach the network'
URL_REASON = 'inside a URL attribute: javascript: or data: payloads reach the browser'
QUOTED_REASON = 'inside a quoted attribute value; escaping the quote ends it'
ESCAPED_ATTRIBUTE_REASON = (
    'the payload closed the quoted attribute and its own tag follows: '
    'the parser is already outside the value'
)
UNQUOTED_REASON = 'in an unquoted attribute value, where a space starts a new attribute'
MARKUP_REASON = 'in text position with its own tag: the markup is parsed'
TEXT_REASON = 'in text position without markup; needs a tag to do anything'



@dataclass(frozen=True, slots=True)
class Reflection:
    '''One reflection and what its surroundings allow.'''

    kind: str
    executable: bool
    reason: str
    excerpt: str = ''

    def as_dict(self) -> dict:
        return {'context': self.kind, 'executable': self.executable,
                'reason': self.reason, 'excerpt': self.excerpt}


def _excerpt(text: str, index: int, needle: str, width: int = 40) -> str:
    start = max(0, index - width)
    end = min(len(text), index + len(needle) + width)
    return text[start:end].replace('\n', ' ')


def _open_tag(prefix: str):
    '''The tag the needle sits inside, or None when it is in text position.'''
    last_lt = prefix.rfind('<')
    last_gt = prefix.rfind('>')
    if last_lt < 0 or last_lt < last_gt:
        return None
    chunk = prefix[last_lt:]
    name = ''
    for char in chunk[1:]:
        if char.isalnum() or char in ('-', ':'):
            name += char
        else:
            break
    return name.lower(), chunk


def _inside(prefix: str, tag: str) -> bool:
    low = prefix.lower()
    return low.rfind('<' + tag) > low.rfind('</' + tag)


def _unclosed_quote(chunk: str) -> str:
    '''The quote character still open at the end of the chunk, or empty.'''
    single = double = 0
    escaped = False
    for char in chunk:
        if escaped:
            escaped = False
            continue
        if char == chr(92):
            escaped = True
            continue
        if char == chr(39):
            single ^= 1
        elif char == chr(34):
            double ^= 1
    if double:
        return chr(34)
    if single:
        return chr(39)
    return ''


def _attribute_name(chunk: str) -> str:
    '''The attribute being written, given the text since the tag opened.

    The chunk still carries the tag name and may end in an opening quote, so both
    have to come off before the last token means anything: '<a href="' is href.
    '''
    trimmed = chunk.rstrip().rstrip(chr(34) + chr(39)).rstrip()
    if trimmed.endswith('='):
        trimmed = trimmed[:-1].rstrip()
    pieces = trimmed.split()
    name = pieces[-1] if pieces else trimmed
    if '=' in name:
        name = name.split('=')[0]
    return name.lstrip('<').lower()


def classify(document: str, needle: str, *, offset: int = None) -> Reflection:
    '''Classify where needle sits inside document.

    offset picks a later occurrence; without it the first is used. An absent needle
    is reported as absent: the caller asked the wrong question.
    '''
    if not needle:
        return Reflection('absent', False, 'empty needle')
    index = document.find(needle) if offset is None else document.find(needle, offset)
    if index < 0:
        return Reflection('absent', False, 'needle not found in the document')

    prefix = document[:index]
    excerpt = _excerpt(document, index, needle)

    if prefix.rfind('<!--') > prefix.rfind('-->'):
        return Reflection('comment', False, COMMENT_REASON, excerpt)

    if _inside(prefix, 'script'):
        body = prefix[prefix.lower().rfind('<script'):]
        if _unclosed_quote(body):
            return Reflection('script', False, SCRIPT_STRING_REASON, excerpt)
        return Reflection('script', True, SCRIPT_CODE_REASON, excerpt)

    if _inside(prefix, 'style'):
        return Reflection('style', True, STYLE_REASON, excerpt)

    tag = _open_tag(prefix)
    if tag is not None:
        name, chunk = tag
        attribute = _attribute_name(chunk)
        if attribute in URL_ATTRIBUTES:
            return Reflection('url_attribute', False, URL_REASON, excerpt)
        if _unclosed_quote(chunk):
            # The value is still open, so the question is whether the PAYLOAD closes
            # it. A payload that starts with the same quote the attribute opened with
            # - or with > - ends the value and everything after it is markup.
            opened = _unclosed_quote(chunk)
            if needle[:1] in (opened, '>', '/') or opened in needle:
                return Reflection('attribute', True, ESCAPED_ATTRIBUTE_REASON, excerpt)
            return Reflection('attribute', False, QUOTED_REASON, excerpt)
        return Reflection('attribute', False, UNQUOTED_REASON, excerpt)

    if needle.lstrip().startswith('<') or '<' in needle:
        # A tag anywhere in the payload is markup once it lands in text position;
        # requiring it at the first character missed the ">"><svg>" shape.
        return Reflection('markup', True, MARKUP_REASON, excerpt)
    return Reflection('text', False, TEXT_REASON, excerpt)


def verdict(reflection: Reflection):
    '''(executable, why) - the pair a finding should carry.'''
    return reflection.executable, reflection.reason


__all__ = ['EXECUTABLE', 'Reflection', 'URL_ATTRIBUTES', 'classify', 'verdict']