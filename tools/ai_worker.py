"""A long-lived AI worker: one process, many requests, JSON lines.

The Go console backend used to spawn 'python -m lowhunt triage' per click, which
cost 0.5-1s of interpreter start-up before the model was even asked. The prompt
logic must stay in Python (it is the one place it is written), so the fix is a
process that stays up and answers one JSON line per request.

Protocol, one object per line in each direction:

    {"op": "triage",  "report": "...json", "model": "...", "lang": "en"}
    {"op": "explain", "report": "...json", "index": 0, "model": "...", "lang": "en"}

    {"ok": true, "text": "..."} | {"ok": false, "error": "..."}
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# The worker lives in tools/, next to the package rather than inside it.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _handle(request: dict) -> dict:
    from lowhunt import triage as triage_mod

    op = request.get("op")
    report = request.get("report")
    model = str(request.get("model") or "")
    lang = str(request.get("lang") or "en")
    if not model:
        return {"ok": False, "error": "model is required"}
    if not report:
        return {"ok": False, "error": "report is required"}

    if op == "triage":
        with open(report, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        return {"ok": True, "text": triage_mod.triage(payload, model, lang=lang)}

    if op == "explain":
        with open(report, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
        findings = payload.get("findings") or []
        index = int(request.get("index") or 0)
        if index < 0 or index >= len(findings):
            return {"ok": False, "error": "no such finding"}
        return {"ok": True, "text": triage_mod.explain(findings[index], model, lang=lang)}

    return {"ok": False, "error": "unknown op: " + str(op)}


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError as exc:
            reply = {"ok": False, "error": "bad json: " + str(exc)}
        else:
            try:
                reply = _handle(request)
            except Exception as exc:  # a worker must never die on one bad request
                reply = {"ok": False, "error": type(exc).__name__ + ": " + str(exc)}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
