"""Structured logging (B9): one JSON object per line.

The console and the web UI already emit the same events in different shapes;
giving both a JSON formatter means a log can be parsed by a script instead of a
regex, and a support request can carry a file that is actually machine-readable.

Opt-in on purpose: a human reading a terminal prefers the plain formatter, and
switching the default would break every existing workflow that greps the log.
"""

from __future__ import annotations

import json
import logging

from lowhunt.utils import LOG

_STANDARD = ("name", "msg", "args", "levelname", "levelno", "pathname", "filename",
             "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
             "created", "msecs", "relativeCreated", "thread", "threadName",
             "processName", "process", "taskName")


class JsonFormatter(logging.Formatter):
    """Render a record as a single JSON object with the useful fields flat."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key not in _STANDARD and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure(enabled: bool = True) -> None:
    """Swap the root logger's formatter for JSON, or back to the plain one."""
    for handler in LOG.handlers or logging.getLogger().handlers:
        handler.setFormatter(JsonFormatter() if enabled else logging.Formatter("%(message)s"))


__all__ = ["JsonFormatter", "configure"]
