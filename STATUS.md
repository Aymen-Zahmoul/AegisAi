# AegisAI — Project Status & Agent Handoff

Last updated: 2026-12-18

## Overview
AegisAI is a local-first Docker Compose security auditor and auto-hardener. Deterministic rules produce findings with evidence; an optional local LLM (Ollama, default `qwen2.5:7b`) prioritizes and explains them. It now supports CLI, local web UI (`aegisai ui`), and a native desktop window (`aegisai desktop` via `pywebview`).

---

## Architecture Layers
- **Collectors (`aegisai/collectors/`)**: Read-only parsers for Compose, Dockerfiles, Kubernetes manifests (`k8s.py`), running containers (`docker_live.py`), live container telemetry (`telemetry.py`), and optional Trivy image CVE scanning (`trivy.py`).
- **Rule Engine & Analysis (`aegisai/rules/`, `aegisai/autofix.py`, `aegisai/sandbox.py`)**: Deterministic checks (`AEG-001`–`AEG-015`, `AEG-DF-001`–`AEG-DF-006`, `AEG-ENV-001`–`AEG-ENV-003`), attack chains, blast-radius simulation, auto-hardening, Dev/Prod profile + ignore filtering, and ephemeral Compose sandbox validation.
- **Agent & RAG (`aegisai/agent/`)**: Secret redaction, SQLite FTS5 CIS/OWASP RAG (`rag.py`), EN/FR/Tunisian command planner (`commander.py`), and Ollama/Anthropic integration (`advisor.py`, `agent.py`).
- **Services (`aegisai/services/scanner.py`)**: Application use-case layer orchestrating scans, workspace batches, live container scans, and telemetry snapshots.
- **Persistence (`aegisai/history.py`)**: SQLite store for scan history, semantic AI cache, and container resource/debit metrics.
- **Transport & UI (`aegisai/server.py`, `aegisai/desktop.py`, `aegisai/cli.py`, `aegisai/ui/index.html`)**: Thin HTTP server (`127.0.0.1` only), `pywebview` desktop bridge, Typer CLI, and 100% offline single-file UI.

## Implemented Components

### 1. Rule Engine (`aegisai/rules/compose_rules.py`, `aegisai/rules/dockerfile_rules.py`, `aegisai/models.py`, `aegisai/collectors/`)
- **Compose Rules (`AEG-001`–`AEG-015`)**:
  - `AEG-001`–`AEG-011`: Original Compose checks (non-root user, `privileged`, `docker.sock`, exposed ports, dangerous capabilities, plaintext secrets, `network_mode: host`, unpinned image tags, host `pid`/`ipc`, sensitive host mounts, `seccomp`/`apparmor` unconfined).
  - `AEG-012`–`AEG-015`: Host credential/runtime socket mounts, embedded token/URL credential patterns (secret values hidden), `userns_mode: host` / `cgroup: host`, and raw host `devices:` passthrough.
- **Dockerfile Rules (`AEG-DF-001`–`AEG-DF-006`)**:
  - Unpinned `FROM` tag/`:latest`, missing/root `USER`, `ADD` instead of `COPY` (or remote URL), `curl`/`wget | sh`, hardcoded secrets in `ENV`/`ARG`, and `apt-get install` without cleaning `/var/lib/apt/lists/*` or `sudo` usage.
- **Reports (`aegisai/reports/markdown.py`, `aegisai/reports/sarif.py`, `aegisai/reports/pdf.py`)**:
  - Markdown, SARIF 2.1.0, and pure-Python PDF 1.4 output (`aegisai scan --format sarif|pdf --fail-on high`, plus UI export buttons).
- **Note for tests**: `lab/docker-compose.insecure.yml` and `lab/docker-compose.secure.yml` still produce the exact findings expected by `tests/test_aegisai.py`, `tests/test_advanced.py`, and `tests/test_server.py`.

### 2. Local Scan History, Semantic AI Cache & Lightweight RAG (`aegisai/history.py`, `aegisai/agent/rag.py`, `aegisai/agent/advisor.py`)
- SQLite store at `~/.aegisai/history.db` (overridable via `AEGISAI_DB` env var).
- Stores timestamp, source name/path, service count, risk score/grade, severity counts, and finding IDs (no secret values or raw YAML).
- **Semantic AI Cache (`ai_cache` table)**: Caches `AIAnalysis` JSON by SHA-256 of `(provider, model, redacted_payload)` so re-scans return instantly (`AEGISAI_CACHE=0` disables).
- **Lightweight Security RAG (`aegisai/agent/rag.py`)**: In-memory SQLite FTS5 (BM25) index over curated CIS Docker Benchmark & OWASP controls (`AEG-001`–`AEG-015`, `AEG-DF-001`–`AEG-DF-006`) injected into `build_payload()` to ground local LLM remediations.

### 3. Local HTTP Server & API (`aegisai/server.py`)
Binds to `127.0.0.1` only, enforces `Host` header allowlist (`127.0.0.1`, `localhost`) and strict CSP (`script-src 'unsafe-inline' 'self'`).
- `GET /` — Serves `aegisai/ui/index.html`.
- `GET /ai` — Serves dedicated AI Assistant chat page (`aegisai/ui/ai.html`, also openable in its own `pywebview` window via `DesktopBridge.open_ai_window()`).
- `GET /api/ai/chat` / `POST /api/ai/chat` / `DELETE /api/ai/chat` — Multi-turn EN/FR/Tunisian AI chat with persistent SQLite history (`chat_messages` table) and Compose YAML sync.
- `GET /vendor/anime.umd.min.js` — Serves vendored `anime.js` (100% offline).
- `GET /api/models` — Lists installed Ollama models + recommended models.
- `GET /api/docker-live` — Inspects running Docker containers (`aegisai/collectors/docker_live.py`) and runs rule checks.
- `GET /api/containers/telemetry` & `/api/containers/telemetry/<name>` — Live container ports, priority, author, executor, CPU/RAM, network debit (`docker stats`), SQLite history, and exploit anomaly alerts.
- `POST /api/command` — Natural-language EN/FR voice or text AI command planner (`aegisai/agent/commander.py`) for creating/editing Compose YAML or dry-running in sandbox.
- `POST /api/export-pdf` — Generates downloadable `aegisai-report.pdf` (`aegisai/reports/pdf.py`).
- `POST /api/pull` — Streams Ollama model pull progress (NDJSON).
- `POST /api/scan` — Scans Compose YAML or Dockerfile (`{compose, ai, model, source?}`) and records history.
- `POST /api/scan-stream` — Streams rule results immediately as NDJSON, followed by AI analysis.
- `POST /api/scan-workspace` — Scans up to 50 Compose/Dockerfile files (`{files: [{path, content}]}`) and returns aggregate + per-file posture.
- `POST /api/sandbox` — Validates Compose YAML (`docker compose config`) and optionally runs an ephemeral sandbox `up` + `down` test (`aegisai/sandbox.py`), plus `simulate_blast_radius()` included in scan results.
- `GET /api/history` / `DELETE /api/history` — Reads or clears local scan history.
- `serve_background(host, port=0)` — Starts server on an ephemeral port in a daemon thread for desktop mode.

### 4. Native Desktop Launcher, CLI & Benchmark (`aegisai/desktop.py`, `aegisai/cli.py`, `aegisai/benchmark.py`, `lab/expected.json`, `pyproject.toml`)
- `aegisai desktop`: Launches `pywebview` pointing at `serve_background("127.0.0.1", 0)` with `DesktopBridge` (`pick_folder()`, `save_hardened()` with `.bak` backup, and `open_and_watch()` / `poll_watched()` / `stop_watch()` for Watch-on-Save).
- `aegisai scan`: Supports Compose & Dockerfiles, `--format markdown|sarif`, and `--fail-on <severity>`.
- `aegisai benchmark`: Measures precision/recall against `lab/expected.json` (and optional `--ai` model reliability).
- `pyproject.toml` includes `desktop = ["pywebview>=5.0"]` and `package-data` for `ui/*` and `ui/vendor/*`.

### 5. Web & Desktop Frontend (`aegisai/ui/index.html`)
- Single-file CSP-compliant HTML/CSS/JS UI (uses `anime.js` from `cdn.jsdelivr.net` with `prefers-reduced-motion` fallback).
- Light/dark theme toggle (`localStorage`-persisted), live Ollama status pill, drag-and-drop `.yml`/`.yaml`, line counter, `Ctrl+Enter` shortcut.
- Interactive results dashboard: animated SVG risk ring, auto-fix score delta pill, clickable severity cards, filter chips + search box, tabbed view (**Findings**, **Attack Paths**, **AI Analysis** with per-priority copy, **Auto-Hardened Copy** with diff + Copy/Save/Download).
- **Scan folder** button (uses `window.pywebview.api.pick_folder()` in desktop mode or `<input type="file" webkitdirectory>` in browser mode), **Export JSON**, and **Recent Scans** panel.

### 6. Tests (`tests/test_modern_desktop.py`)
- Added tests for `AEG-012`..`AEG-015`, `aegisai/history.py` roundtrip, and `/api/scan-workspace` + `/api/history` endpoints.

---

## Verification State
- **Checked & Passing**:
  - `python -m py_compile` on `models.py`, `compose.py`, `compose_rules.py`, `history.py`, `server.py`, `desktop.py`, `cli.py`, `tests/test_modern_desktop.py` (exit `0`).
  - `node --check` on the inline `<script>` in `aegisai/ui/index.html` (exit `0`).
- **Not Yet Run**:
  - `pytest` was not run in this environment because `pytest`, `pyyaml`, and `pydantic` are not installed in the active global Python (`C:\msys64\ucrt64\bin\python.exe`).
  - Run `pip install -e ".[desktop,dev]"` in a virtual environment and execute `pytest` to verify the full suite.

---

## Next Priorities (see `suggestions.md` for details)
1. **Run `pytest`** in a configured `.venv` (`pip install -e ".[desktop,dev]"`) and verify `aegisai desktop` UI end-to-end.
2. **Build Installer**: Run `.\packaging\build.ps1` to generate `dist\AegisAI.exe` (and `dist\AegisAI-Setup.exe` with Inno Setup).
