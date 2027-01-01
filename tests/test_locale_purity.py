"""The Chinese name table must be Chinese.

14 of the 705 entries in ``i18n.CHECKS_ZH`` were Japanese - kana and all - left over
from an import that mixed the two. Nothing caught it: the UI rendered the string, the
API returned it under ``name_zh``, and only a human reading kana in a Chinese field
would notice. A machine can notice.
"""

from __future__ import annotations

import re

from lowhunt import i18n

KANA = re.compile(r"[\u3040-\u30ff]")


def test_chinese_check_names_contain_no_kana():
    offenders = {cid: text for cid, text in i18n.CHECKS_ZH.items() if KANA.search(text)}
    assert not offenders, (
        "CHECKS_ZH holds Japanese text (translate it, do not delete the entry):\n"
        + "\n".join(f"{cid}: {text}" for cid, text in list(offenders.items())[:8])
    )


def test_chinese_ui_strings_contain_no_kana():
    table = i18n.UI.get("zh", {})
    offenders = {key: text for key, text in table.items() if KANA.search(str(text))}
    assert not offenders