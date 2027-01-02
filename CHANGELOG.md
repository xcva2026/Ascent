# Changelog

## 1.0.0-b3-Pro — 2027-01-02

Release name **Ascent-1.0.0-b3-Pro** (tag `v1.0.0-b3-Pro`). Python package metadata
records the PEP 440 form of the same version, `1.0.0b3+pro`.

- Local-model calls now bound `/api/generate` with `options.num_predict` (1024)
  and a low temperature unless the caller supplies their own options. A small
  model could fall into a repetition loop and keep generating until the context
  filled; on CPU that showed up as the console's AI summary sitting on
  "生成中…" for minutes and kept the Ollama runner busy for every later request.
- Console race fixes found by a browser click-through: cancelling a scan and
  starting a new one used to let the empty run's async "restore latest" history
  load overwrite the new job id, so the fresh run showed as stopped with the old
  run's state; polls now ignore answers for a job that is no longer current, and
  restore/history loads are skipped while a scan is starting or running.
- `lowhunt shot -o` now tolerates a destination without an extension (appends
  `.png`) or an existing directory (writes `shot-<url>.png` there). Chromium
  silently refuses both and exits 0, which surfaced as the misleading "browser
  exited without writing a file".
- Quiet Windows scan logs: the Proactor event loop printed a full traceback for
  every keep-alive socket reset while closing (`_ProactorBasePipeTransport`
  raising `ConnectionResetError`). The engine now filters those connection
  teardown exceptions on its loop and leaves every other loop error on the
  default handler.
- `scan --help` no longer hardcodes stale profile counts (it said 156 / 386 /
  8384 while the tree held more); the levels are described in words and a test
  pins the wording plus the progressive selection.
- **Web console fixes**: the advanced panel's login block now shows real labels
  in all three languages (missing translation keys used to render as
  `scan.auth`, `scan.loginUrl`, …), the profile chips actually reach the
  backend (`quick` / `standard` / `full`, with hand-tuned numbers switching to
  `custom`), switch labels no longer wrap one glyph per line, the check list
  keeps four aligned columns, history and diff times are shown in local time,
  export links keep the API token, opening a history row sets the job id so
  "Build curl" / "Open HTML report" / "Explain" work there too, CSV and the
  check grouping act on the current filter, and a vanished job stops polling
  instead of leaving Start disabled. `tests/test_webui_assets.py` locks the
  label coverage and layout rules.
- **Console repro/explain fixed**: `Api.repro` and `Api.explain` indexed the
  per-target result list as if it were a finding list, so "Build curl" returned
  an empty command and "Explain" got an empty finding. Findings are now
  flattened across stored results (with a live-job fallback before a run is
  reaped into history), report serving uses the same fallback, and the copy
  button falls back to a selection copy with a visible failure label instead
  of an unhandled clipboard rejection.
- **HTML report fixes**: the HTML report now carries the same ranked
  `Fix first` table as Markdown/JSON, section headings and the rate-chart
  labels follow the report language (they were hardcoded English), and the
  requests/s panel is styled like the rest of the report.
- **Fix first**: every report now opens with a ranked queue (`priority.py`),
  combining severity, confidence, proof tier and a "readily exploited class"
  bump for CWEs with ready-made exploit patterns; JSON carries `fix_first`,
  Markdown/HTML get a `## Fix first` table.
- **Labeled adjudication eval** (`tools/ai_eval.py` + `tools/ai_eval_cases.json`):
  ten labeled cases run the real pipeline and compare with reviewer verdicts;
  pass@1 is asserted in the test suite, and `--model` is the seam for scoring a
  local Ollama judge against the same labels.
- Boolean-based SQL injection now also covers **numeric context**
  (`1 AND 1=1` vs `1 AND 1=2`), with a planted recall-lab row; the string
  context keeps its existing path.
- False-positive regression corpus (`tests/test_fp_regression.py`): redirect
  hops, 405/200-ok login actions, generic not-found pages, AI lookalikes and
  actuator health must all stay quiet.
- `lowhunt report --format pdf`: print the HTML report to PDF with headless
  Chrome/Edge (no browser is a clean error).
- `tools/release.py --publish` now writes a `SHA256SUMS` file next to the zip.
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
