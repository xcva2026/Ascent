# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `main` (1.0.0-b4 and later) | yes |
| `1.0.0-b3` and earlier | no |

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**). Do not open a public issue for a
security problem in the scanner itself.

A useful report includes:

- the version or commit you ran (`lowhunt --version`);
- the target kind (URL, TLS service, local file) and the command line;
- the check id involved, if the problem is in a rule;
- what happened versus what you expected, with the smallest reproducer you can
  share;
- for a false positive or false negative, the request/response pair from the
  JSON report (`evidence` block) — redact anything sensitive first.

You can expect an acknowledgement within a few days. This is a small,
maintainer-led project, so fixes are best-effort; a coordinated disclosure
timeline will be agreed in the report thread.

## Scope

In scope:

- the scanner code in this repository (`lowhunt/`, `run.py`, `扫描.py`, `sdk/`,
  `tools/`, `examples/`);
- the GitHub Action in `action.yml`;
- the MCP server (`lowhunt mcp`), including its target/profile/safety rails and
  the named-account handling;
- the local web console (`lowhunt ui`) and desktop shell.

Out of scope:

- findings produced against third-party systems — report those to the owner of
  that system, not here;
- the accuracy of a check on a specific target without a reproducible
  request/response pair;
- dependency vulnerabilities that are already public and have an upstream fix
  (open an issue or a Dependabot PR instead).

## Using the scanner responsibly

Ascent-b3 sends real HTTP requests and some checks are intrusive. Only scan
systems you own or have written permission to test. For production systems,
start with `--safety-level safe` (or `passive`), keep `--rate` low, and read
`docs/usage.md` before enabling `--aggressive`, `--timing` or the `full`
profile. The MCP server defaults to loopback-only targets and caps the profile
and safety level for the same reason.

## Secrets in reports

Findings can contain request and response excerpts. The scanner redacts common
credential shapes, but you should still review a report before sharing it:
`lowhunt report scan.json --min-confidence confirmed` is a quick way to keep
only the findings the response itself proves.
