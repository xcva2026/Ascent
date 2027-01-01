"""Generate a client skeleton from api/openapi.yaml, and diff it (roadmap D1).

Two things, one source:

    python tools/gen_sdk.py --emit build/sdk      # write a stdlib client
    python tools/gen_sdk.py --check               # which operations the
                                                  # hand-written SDK lacks

The generator is deliberately dumb: one method per operation, path parameters
as keyword args, JSON in and out. It is not meant to replace sdk/python (which
has retries, streaming and identity), it is the reference the hand-written layer
is compared against - that is what "diff the generated against the hand-written"
means in practice.
"""

from __future__ import annotations

import argparse
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "api" / "openapi.yaml"
SDK = ROOT / "sdk" / "python" / "lowhunt_sdk.py"


def operations(spec_path: pathlib.Path = SPEC) -> list[tuple[str, str, str]]:
    """(method, path, function name) for every operation in the spec."""
    found = []
    path = ""
    for line in spec_path.read_text(encoding="utf-8").splitlines():
        match = re.match(r"^  (/[^:]*):", line)
        if match:
            path = match.group(1)
            continue
        match = re.match(r"^    (get|post|put|delete|patch):", line)
        if match and path:
            name = re.sub(r"[^a-z0-9]+", "_", path.replace("{", "").replace("}", "_")).strip("_")
            found.append((match.group(1).upper(), path, name))
    return found


def emit(directory: pathlib.Path, ops) -> pathlib.Path:
    directory.mkdir(parents=True, exist_ok=True)
    lines = ["\"\"\"Generated from api/openapi.yaml - do not edit.\"\"\"",
             "from __future__ import annotations",
             "",
             "import json",
             "import urllib.request",
             "",
             "",
             "class GeneratedClient:",
             "    def __init__(self, base: str, token: str = \"\") -> None:",
             "        self.base = base.rstrip(\"/\")",
             "        self.token = token",
             "",
             "    def _call(self, method: str, path: str, body=None):",
             "        data = json.dumps(body).encode() if body is not None else None",
             "        request = urllib.request.Request(self.base + path, data=data, method=method)",
             "        if data is not None:",
             "            request.add_header(\"Content-Type\", \"application/json\")",
             "        if self.token:",
             "            request.add_header(\"X-Lowhunt-Token\", self.token)",
             "        with urllib.request.urlopen(request, timeout=30) as response:",
             "            return json.loads(response.read() or b\"{}\")",
             ""]
    for method, path, name in ops:
        params = re.findall(r"{([a-z_]+)}", path)
        signature = ", ".join(["self"] + ["%s: str" % p for p in params]
                              + (["body=None"] if method in ("POST", "PUT", "PATCH") else []))
        target = path
        for param in params:
            target = target.replace("{" + param + "}", "{%s}" % param)
        lines.append("    def %s(%s):" % (name, signature))
        if params:
            lines.append("        path = \"%s\".format(%s)" % (target, ", ".join(params)))
        else:
            lines.append("        path = \"%s\"" % target)
        argument = "body" if method in ("POST", "PUT", "PATCH") else "None"
        lines.append("        return self._call(\"%s\", path, %s)" % (method, argument))
        lines.append("")
    target = directory / "generated_client.py"
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return target


def missing_from_sdk(ops, sdk_path: pathlib.Path = SDK) -> list[str]:
    text = sdk_path.read_text(encoding="utf-8")
    missing = []
    for method, path, _name in ops:
        # the hand-written client builds URLs from these literals; a path with a
        # placeholder counts as covered when its stable prefix appears
        probe = path.split("{")[0].rstrip("/")
        if probe not in text:
            missing.append("%s %s" % (method, path))
    return missing


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="OpenAPI client generation and diff")
    parser.add_argument("--emit", default=None, metavar="DIR")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    ops = operations()
    print("%d operation(s) in the spec" % len(ops))
    if args.emit:
        path = emit(pathlib.Path(args.emit), ops)
        print("wrote %s" % path)
    if args.check:
        missing = missing_from_sdk(ops)
        for item in missing:
            print("missing from sdk/python: %s" % item)
        if missing:
            return 2
        print("sdk/python covers every operation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
