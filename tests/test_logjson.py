"""B9: one JSON object per log line, opt-in.

A log you cannot parse is a log you paste into a chat window. The formatter has
to keep the message readable, flatten the extra fields, and switch back cleanly
so an existing workflow that greps the plain formatter keeps working.
"""

from __future__ import annotations

import json
import logging

from lowhunt import logjson


def _capture(formatter: logging.Formatter) -> logging.LogRecord:
    record = logging.LogRecord(
        name="lowhunt", level=logging.INFO, pathname="x.py", lineno=1,
        msg="scanning %s", args=("https://example.com",), exc_info=None,
    )
    record.target = "https://example.com"
    return record


def test_formatter_emits_one_json_object_with_fields():
    payload = json.loads(logjson.JsonFormatter().format(_capture(None)))
    assert payload["level"] == "info"
    assert payload["message"] == "scanning https://example.com"
    assert payload["target"] == "https://example.com"
    assert payload["ts"]


def test_percent_in_the_value_is_not_double_formatted():
    record = logging.LogRecord(
        name="lowhunt", level=logging.WARNING, pathname="x.py", lineno=1,
        msg="rate %s of the budget left", args=("50%",), exc_info=None,
    )
    payload = json.loads(logjson.JsonFormatter().format(record))
    assert payload["message"] == "rate 50% of the budget left"


def test_configure_switches_formatter_and_back():
    logger = logging.getLogger("lowhunt")
    handler = logging.StreamHandler()
    logger.addHandler(handler)
    try:
        logjson.configure(True)
        assert isinstance(handler.formatter, logjson.JsonFormatter)
        logjson.configure(False)
        assert not isinstance(handler.formatter, logjson.JsonFormatter)
    finally:
        logger.removeHandler(handler)
