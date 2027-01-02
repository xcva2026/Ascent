# Changelog

## Unreleased

- `lowhunt report <scan.json>`: re-render a saved JSON report offline into
  html / markdown / sarif / csv / junit / evidence-diff, with optional
  `--min-severity`, `--min-confidence` and `--min-proof` filters.
- Confidence and proof floors on `scan` (`--min-confidence`, `--min-proof`) and
  a `verdicts` block in the JSON report (counts per confidence tier, per proof
  tier and the weakest tier present).
- AI infrastructure exposure checks (`LH-AI-001`..`LH-AI-014`): Ollama,
  Open WebUI, Gradio, Streamlit, OpenAI-compatible inference servers, LiteLLM,
  MCP over HTTP, Qdrant, Weaviate, Chroma, ComfyUI, llama.cpp,
  text-generation-webui and Flowise answering without authentication. Each has
  a planted fixture in the recall lab.
- Token and client depth: JWT `jku`/`x5u` key-pointer and embedded `jwk`
  (`LH-TOK-005`, `LH-TOK-006`), prototype-pollution merge sink (`LH-PROTO-002`),
  `window.open` fed from the URL (`LH-CLT-007`), and weak certificate key /
  signature detection (`LH-TLS-006`).
- Mail authentication depth (`LH-EML-002`..`LH-EML-004`): MTA-STS, TLS-RPT and
  DKIM selector records, with unit tests for the DNS-record logic.
- MCP server: `list_scans`, `get_results` and `get_finding` tools plus a
  `scan_id` on every scan, and `--accounts <yaml>` for named sign-in accounts
  (password from an environment variable, host-bound, never returned to the
  agent); `list_accounts` exposes names and hosts only.
- Repository governance: composite GitHub Action (`action.yml`), `SECURITY.md`,
  `CONTRIBUTING.md`, `CITATION.cff`, `llms.txt`, and README badges.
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
