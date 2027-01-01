# Changelog

## Unreleased

- `lowhunt mcp`: serve the scanner to AI agents over the Model Context Protocol
  (stdio). Three tools (list checks, explain a check, run one scan); two rails
  set once at startup and not per call: `--allow-target` (default: loopback only)
  and `--max-profile` (default: standard). Optional extra: `pip install 'ascent-b3[mcp]'`.
- CI: the lab workflow installs `-e ".[lab]"` and only triggers on main; the TLS
  lab names its missing package instead of dying silently.

## 1.0.0-b3

First public build (Ascent-b3). See README for what the scanner does and how to run it.
