"""Lightweight local RAG over curated CIS Docker & OWASP controls using SQLite FTS5."""
from __future__ import annotations

import sqlite3

from aegisai.models import Finding

# Curated, verified security controls (no external vector DB or network calls required).
CONTROLS: list[tuple[str, str, str, str]] = [
    ("AEG-001", "CIS Docker Benchmark 4.1", "non-root user container",
     "Create a dedicated non-root user in the Dockerfile or set 'user: \"1000:1000\"' in Compose to limit container breakout impact."),
    ("AEG-002", "CIS Docker Benchmark 5.4", "privileged container isolation",
     "Never run containers with 'privileged: true'; it disables AppArmor/Seccomp and grants all Linux capabilities."),
    ("AEG-003", "CIS Docker Benchmark 5.31", "docker.sock socket escape",
     "Do not mount /var/run/docker.sock. Anyone with socket access can spawn a privileged host container."),
    ("AEG-004", "CIS Docker Benchmark 5.13", "ports loopback binding database",
     "Bind internal or database ports to 127.0.0.1 (e.g. '127.0.0.1:5432:5432') or keep them on an internal Docker network."),
    ("AEG-005", "CIS Docker Benchmark 5.3", "cap_add cap_drop Linux capabilities",
     "Use 'cap_drop: [ALL]' and add back only minimal capabilities; avoid SYS_ADMIN, SYS_PTRACE, and NET_ADMIN."),
    ("AEG-006", "OWASP Secrets Management", "plaintext environment secret password",
     "Never store literal secrets in 'environment:'. Use Docker secrets ('_FILE' suffix) or an untracked .env file."),
    ("AEG-007", "CIS Docker Benchmark 5.9", "network_mode host namespace",
     "Avoid 'network_mode: host'; it exposes host network interfaces and bypasses container network isolation."),
    ("AEG-008", "Docker Supply Chain Best Practice", "image tag latest digest pin",
     "Pin immutable image tags or SHA256 digests (e.g. nginx:1.27.2@sha256:...) to prevent supply-chain drift."),
    ("AEG-009", "CIS Docker Benchmark 5.15 / 5.16", "pid ipc host namespace",
     "Do not share host PID or IPC namespaces ('pid: host', 'ipc: host'), which allow inspecting or signaling host processes."),
    ("AEG-010", "CIS Docker Benchmark 5.5", "sensitive host directory mount volumes",
     "Avoid mounting host system paths (/, /etc, /proc, /sys, /var/run); mount only specific app subdirectories as :ro."),
    ("AEG-011", "CIS Docker Benchmark 5.21", "seccomp apparmor unconfined",
     "Keep default seccomp and AppArmor profiles enabled; add 'no-new-privileges:true' under security_opt."),
    ("AEG-012", "CIS Docker Benchmark 5.5", "ssh aws kube containerd runtime socket mount",
     "Never mount ~/.ssh, ~/.aws, ~/.kube, or containerd/crio sockets; use scoped runtime credentials instead."),
    ("AEG-013", "OWASP Secrets Management", "embedded token URL credentials AWS GitHub",
     "Remove embedded credentials in URLs or tokens (AKIA, ghp_, xox, PEM keys) and rotate exposed credentials immediately."),
    ("AEG-014", "CIS Docker Benchmark 5.28", "userns_mode cgroup host namespace",
     "Keep user and cgroup namespaces isolated; do not set 'userns_mode: host' or 'cgroup: host'."),
    ("AEG-015", "CIS Docker Benchmark 5.18", "host devices passthrough /dev",
     "Do not pass raw host devices ('devices:') into containers unless hardware access is strictly required."),
    ("AEG-DF-001", "Docker Supply Chain Best Practice", "Dockerfile FROM unpinned latest",
     "Pin Dockerfile FROM base images to an explicit version tag or SHA256 digest."),
    ("AEG-DF-002", "CIS Docker Benchmark 4.1", "Dockerfile USER non-root",
     "Add a non-root USER instruction in the final Dockerfile stage before CMD/ENTRYPOINT."),
    ("AEG-DF-003", "CIS Docker Benchmark 4.9", "Dockerfile ADD COPY remote URL",
     "Use COPY instead of ADD for local files; download remote artifacts with checksum verification."),
    ("AEG-DF-004", "Supply-Chain Security", "Dockerfile curl wget pipe shell",
     "Never pipe remote scripts directly into sh/bash; verify SHA256 checksums before execution."),
    ("AEG-DF-005", "OWASP Docker Security", "Dockerfile ENV ARG secret",
     "Never bake secrets into Dockerfile ENV/ARG layers; use BuildKit '--mount=type=secret' or runtime injection."),
    ("AEG-DF-006", "CIS Docker Benchmark 4.6", "Dockerfile apt-get clean sudo",
     "Clean /var/lib/apt/lists/* in the same RUN layer as apt-get install and avoid installing sudo."),
]


def _build_index() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE VIRTUAL TABLE controls USING fts5(rule_id, ref, keywords, guidance)")
    conn.executemany("INSERT INTO controls (rule_id, ref, keywords, guidance) VALUES (?, ?, ?, ?)", CONTROLS)
    return conn


def retrieve_context(findings: list[Finding], limit: int = 4) -> list[dict[str, str]]:
    """Return top matching CIS/OWASP control snippets for the given findings."""
    if not findings:
        return []
    rule_ids = list(dict.fromkeys(f.rule_id for f in findings))
    try:
        conn = _build_index()
        tokens = {tok for f in findings for tok in (f.rule_id, *f.title.split()) if tok.isalnum() or "-" in tok}
        query = " OR ".join(f'"{t}"' for t in list(tokens)[:12])
        rows = conn.execute(
            "SELECT rule_id, ref, guidance FROM controls WHERE controls MATCH ? ORDER BY bm25(controls) LIMIT ?",
            (query, limit),
        ).fetchall()
        conn.close()
        if rows:
            return [{"rule_id": r[0], "ref": r[1], "guidance": r[2]} for r in rows]
    except sqlite3.OperationalError:
        pass
    # Deterministic fallback if FTS5 is unavailable
    by_id = {c[0]: {"rule_id": c[0], "ref": c[1], "guidance": c[3]} for c in CONTROLS}
    return [by_id[rid] for rid in rule_ids if rid in by_id][:limit]
