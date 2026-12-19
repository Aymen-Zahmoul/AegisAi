# AegisAI

An AI agent that audits infrastructure configuration, finds misconfigurations and security risks, and explains how to fix them in context. It runs with a **free local model (Ollama)**: no API key, no cost, and nothing leaves your machine.

**Principle: scanners find the facts, the LLM interprets them.** A rule engine produces findings, each with evidence. The LLM then prioritizes them, correlates them (for example: root user + Docker socket = path to host takeover) and writes remediation. The LLM never decides on its own what is vulnerable, and any finding it invents is dropped.

> Status: v0.2 — Supports Docker Compose, Dockerfiles, live running containers, native desktop mode, SARIF 2.1.0, and local SQLite FTS5 RAG. Read-only: AegisAI never modifies your original files.

## Architecture

```
Compose file -> Collector -> Rule engine -> AI agent (local LLM) -> Markdown report
                (facts)      (findings +     (triage, correlate,
                              evidence)       fix)
```

| Folder | Role |
|---|---|
| `aegisai/collectors/` | Reads Compose, Dockerfiles, Kubernetes manifests, running containers (`docker inspect`), live container stats, and Trivy CVEs (read-only) |
| `aegisai/rules/` | 24 deterministic checks (15 Compose, 6 Dockerfile, 3 `.env`), attack paths, and risk scoring |
| `aegisai/agent/` | Secret redaction, SQLite FTS5 RAG, tool-using agent loop (`verify_fix`), EN/FR/TN command planner |
| `aegisai/reports/` | Markdown, SARIF 2.1.0, and PDF 1.4 reports |
| `aegisai/services/` | Application service layer orchestrating scans, workspace batches, and telemetry |
| `lab/` | A deliberately insecure stack and its hardened version, used as test targets |

## Rules (v0.2)

### Docker Compose & Kubernetes (`AEG-001`–`AEG-015`)

| ID | Check | Severity |
|---|---|---|
| AEG-001 | No explicit non-root user | medium |
| AEG-002 | Privileged container | critical |
| AEG-003 | Docker socket mounted | high |
| AEG-004 | Port published on all interfaces (high for databases) | medium / high |
| AEG-005 | Dangerous Linux capabilities | high |
| AEG-006 | Secret in plain text in the Compose file | high |
| AEG-007 | Host network namespace shared | high |
| AEG-008 | Image tag not pinned | low |
| AEG-009 | Host PID / IPC namespace shared | high |
| AEG-010 | Sensitive host directory mounted | high |
| AEG-011 | Seccomp / AppArmor confinement disabled | high |
| AEG-012 | Host credential (`.ssh`, `.aws`, `.kube`) or containerd/crio socket mounted | high |
| AEG-013 | Embedded credential or token pattern in environment values | high |
| AEG-014 | Host user or cgroup namespace shared (`userns_mode: host`, `cgroup: host`) | high |
| AEG-015 | Raw host device mapped into container (`devices:`) | medium |

### Dockerfiles (`AEG-DF-001`–`AEG-DF-006`) & `.env` (`AEG-ENV-001`–`AEG-ENV-003`)

- **Dockerfiles**: Unpinned `FROM` tag/`:latest` (`AEG-DF-001`), missing/root `USER` (`AEG-DF-002`), `ADD` instead of `COPY` or remote URL (`AEG-DF-003`), `curl`/`wget | sh` (`AEG-DF-004`), hardcoded secrets in `ENV`/`ARG` (`AEG-DF-005`), and uncleaned `apt-get` lists / `sudo` (`AEG-DF-006`).
- **`.env` & `.gitignore`**: Weak/default passwords (`AEG-ENV-001`), embedded tokens (`AEG-ENV-002`), and `.env` missing from `.gitignore` (`AEG-ENV-003`).

References point to CIS Docker Benchmark control titles and the OWASP Docker Security Cheat Sheet. Check the numbering against your benchmark version.

## Quick start (Windows PowerShell)

### 1. Install the free local model

1. Install Ollama from https://ollama.com
2. Download a model (about 4.7 GB):

```powershell
ollama pull qwen2.5:7b
```

On a weaker machine (under 8 GB RAM), use a smaller one: `ollama pull llama3.2:3b`, then pass `--model llama3.2:3b`.

### 2. Install and run AegisAI

```powershell
cd aegisai
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"

pytest
aegisai scan lab\docker-compose.insecure.yml --no-ai
aegisai scan lab\docker-compose.insecure.yml -o report.md
```

The second scan uses the local model. If Ollama is not running or the model is missing, AegisAI prints a clear warning and still gives you the rule-engine report.

### Options

| Option | Meaning |
|---|---|
| `--no-ai` | Rule engine only (instant, no model needed) |
| `--out`, `-o` | Write the report to a file |
| `--format`, `-f` | `markdown` (default) or `sarif` (SARIF 2.1.0 for GitHub Code Scanning) |
| `--fail-on` | Exit with code `2` if any finding meets `critical`, `high`, `medium`, or `low` |
| `--provider`, `-p` | `ollama` (default) or `anthropic` |
| `--model`, `-m` | Model name (default `qwen2.5:7b`) |

Environment variables: `AEGISAI_PROVIDER`, `AEGISAI_MODEL`, `OLLAMA_HOST`, `AEGISAI_TIMEOUT` (seconds, default 300), `AEGISAI_CACHE` (`0` to disable semantic cache), `AEGISAI_DB` (custom SQLite path).

Optional cloud provider: `pip install -e ".[ai]"`, set `ANTHROPIC_API_KEY`, then use `--provider anthropic`.

## Desktop App & Web Interface

```powershell
# Native desktop window (with folder scan, watch-on-save, and save-with-backup)
pip install -e ".[desktop]"
aegisai desktop

# Or run in your local browser (127.0.0.1:8765)
aegisai ui
```

The UI is 100% offline-ready, supports Compose files, Dockerfiles, folder/workspace scanning, live running Docker container inspection (`docker inspect`), local scan history, and Markdown / SARIF / JSON export.

### Build Standalone Desktop Executable / Windows Installer

```powershell
.\packaging\build.ps1
```

Produces `dist\AegisAI.exe` via PyInstaller (and `dist\AegisAI-Setup.exe` if Inno Setup `iscc` is installed).

## Lab Benchmark

```powershell
aegisai benchmark
```

Measures rule precision/recall against `lab/expected.json` (and optional `--ai` model reliability/latency).

## Advanced analysis (no LLM needed)

- **24 deterministic rules** across Compose, Kubernetes, Dockerfiles, and `.env` files.
- **Attack paths & blast radius**: combinations of findings on the same service that are worse together (for example Docker socket + root = host takeover), plus simulated host-escape/credential/network impact.
- **Risk score and grade** (A to F): 100 minus 25 per critical, 12 per high, 5 per medium and 1 per low finding.

## Auto-fix: a hardened copy of your file

```powershell
aegisai fix lab\docker-compose.insecure.yml -o hardened.yml
```

AegisAI removes the clearly dangerous settings (privileged, Docker socket, sensitive mounts, dangerous capabilities, host network/PID/IPC, disabled seccomp/AppArmor) and binds database ports to `127.0.0.1`. Then it scans the result again, so the new score is measured, not promised. The original file is never modified. Things only you can decide (non-root user, secrets, image versions, public web ports) are left alone and counted. Secret values are masked in the displayed diff. The same feature is in the web interface, with Copy and Download buttons.

Limit: the copy is rewritten by PyYAML, so comments of the original are not kept.

## Models from the web interface

The UI detects Ollama, lists your installed models in a dropdown, and can download a recommended model with a progress bar. If Ollama is not installed, it tells you where to get it.

## Safety design

- Read-only: it proposes fixes, a human applies them.
- Only scan infrastructure you own or are authorized to test.
- Secrets are never sent to any LLM, local or cloud: environment values are dropped and the payload is redacted.
- Every finding needs evidence. The model output is validated, casing and types are normalized (small local models are sloppy), the request is retried once if the format breaks, and unknown finding ids are removed.

## Limitations

- Only the Compose file is analyzed: the image's own defaults (for example its built-in user) are not inspected.
- Small local models reason less well than large ones. That is why the rule engine, not the model, decides what is a finding.
- Quote port mappings in Compose files (`"8080:80"`), because YAML can read `22:22` as a number.

## Roadmap

- [x] v0.1: Compose collector, 8 rules, local LLM analysis (Ollama), Markdown report, tests
- [x] v0.2: Running container collector (`docker inspect`), live container telemetry, Dockerfile/K8s/`.env` collectors, and native desktop app (`pywebview`)
- [x] v0.3: Tool-using agent loop (`list_findings`, `get_service`, `get_attack_paths`, `verify_fix`) with trace in Markdown & UI
- [x] v0.4: Lab benchmark (`aegisai benchmark`), SARIF 2.1.0 & PDF export, `--fail-on`, GitHub Actions CI
- [x] v0.5: Local SQLite FTS5 RAG over CIS/OWASP controls and SHA-256 semantic AI cache
