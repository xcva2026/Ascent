# Contributing

Thanks for taking a look. This project is small and maintainer-led; small,
focused pull requests with a test are the easiest to review and merge.

## Development setup

```bash
python -m venv .venv
. .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[dev,lab]"
python -m pytest -q
```

The runtime dependencies are only `httpx`, `rich` and `PyYAML`. The `dev` extra
adds pytest and the test-only packages; `lab` adds `cryptography` for the TLS
fixture; `mcp` adds the MCP SDK.

## The checks that must pass

| Command | What it proves |
|---|---|
| `python tools/lint.py` | zero-dependency static checks (unused imports, long lines, bare excepts) |
| `python -m pytest -q` | full unit + end-to-end suite |
| `python tools/lab/gate.py` | every WSTG family stays at 100% recall on the served lab |
| `python tools/selfcheck.py --fast` | lint, report fields, preflight rules, environment |

`tools/lab/gate.py` is the one that matters most: it starts a fixture per
family, scans it for real, and fails if any planted defect is missed. If you
touch a check, run it before opening a pull request.

## Adding a check

1. Create or extend a module in `lowhunt/checks/`. Checks are discovered by
   import, so no central list needs editing.
2. Give it a unique id (`LH-XXX-NNN`), a `CheckMeta` with `cwe`, `owasp`,
   `remediation` and a `tags` tuple, and a `run()` that returns findings with
   evidence.
3. Prefer a differential or response-shape proof over a keyword match. If a
   rule can only be a heuristic, use `Confidence.TENTATIVE` and say why in the
   summary.
4. Add a planted defect to the matching fixture in `tools/lab/fixtures/` and a
   route that serves it, so `gate.py` proves the rule fires. If a rule genuinely
   cannot be served by the HTTP lab (TLS handshake, real DNS zone, datastore
   port), add it to `NOT_APPLICABLE` in `tools/lab/coverage.py` with the reason
   and cover it with a unit test.
5. Add the Chinese title to `locales/zh.json` and, for medium/high checks, the
   Japanese title to `locales/ja.json` (the test suite enforces both).
6. Add a test under `tests/` and bump the registry count in
   `tests/test_scaffolding.py` with a comment naming the test.
7. Update `CHANGELOG.md` under `## Unreleased`.

## Code style

- Python 3.10+, `from __future__ import annotations`, type hints where they
  help the reader.
- Lines at most 108 characters (the linter enforces this).
- Comments explain *why*, not *what*.
- No new runtime dependency without a strong reason; standard library first.

## Commit messages

Short imperative subject, optional body explaining the trade-off. One logical
change per commit.

## Reporting bugs and false positives

Open an issue with the version, the command line and the relevant finding from
the JSON report (redact secrets). For a false positive, the `evidence` block is
usually enough to reproduce it.
