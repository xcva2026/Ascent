# Changelog

## Unreleased

- Deeper detection rules across API, client-side and deployment surfaces:
  OAuth implicit flow and missing PKCE, GraphQL batching and GET mutations,
  method-override and Content-Type parser differentials, reverse tabnabbing,
  wildcard `postMessage`, DOM clobbering, unsafe `data:` / `javascript:` URIs,
  `document.domain` relaxation, exposed directory indexes, unthrottled login
  and user enumeration, reused CSP nonces, debug switches and credential
  autocomplete. Every new rule carries a planted fixture in the recall lab.
- `lowhunt compliance`: map a report (or a live scan with `--compliance`) to
  WSTG / CWE / OWASP chapters with remediation coverage.
- `lowhunt baseline`: expiring ignore rules (`create` / `check` / `list`, plus
  `scan --baseline`) so CI fails only on new findings and accepted risks cannot
  become permanent blind spots.
- Safety ladder: `--safety-level passive|safe|intrusive|dangerous`, `lowhunt
  safety`, and an `--max-safety-level` rail on the MCP server (default `safe`).
- `lowhunt cbom`: live TLS handshake to a CycloneDX 1.6 cryptographic bill of
  materials, flagging deprecated protocols, weak ciphers and short keys.
- `lowhunt mcp`: serve the scanner to AI agents over the Model Context Protocol
  (stdio). Three tools (list checks, explain a check, run one scan); two rails
  set once at startup and not per call: `--allow-target` (default: loopback only)
  and `--max-profile` (default: standard). Optional extra: `pip install 'ascent-b3[mcp]'`.
- CI: the lab workflow installs `-e ".[lab]"` and only triggers on main; the TLS
  lab names its missing package instead of dying silently.

## 1.0.0-b3

First public build (Ascent-b3). See README for what the scanner does and how to run it.
