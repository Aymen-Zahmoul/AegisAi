"""Deterministic security rules for Dockerfiles (AEG-DF-001 through AEG-DF-006)."""
from __future__ import annotations

import re

from aegisai.collectors.dockerfile import DockerfileData
from aegisai.models import SEVERITY_ORDER, Finding, Severity
from aegisai.rules.compose_rules import SECRET_KEY, SECRET_VALUE_PATTERNS

CIS = "CIS Docker Benchmark: "
PIPE_TO_SHELL_RE = re.compile(r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sh|bash|zsh|ash|python|perl)\b", re.I)
APT_INSTALL_RE = re.compile(r"\bapt-get\s+install\b", re.I)
APT_CLEAN_RE = re.compile(r"/var/lib/apt/lists", re.I)
SUDO_RE = re.compile(r"(?:^|[;&\s])sudo\b|\bapt-get\s+install\b[^;\n]*\bsudo\b", re.I)


def _df_finding(rule_id: str, target: str, title: str, severity: Severity, evidence: str, ref: str, remediation: str) -> Finding:
    return Finding(
        id=f"{rule_id}:{target}",
        rule_id=rule_id,
        title=title,
        severity=severity,
        service=target,
        evidence=evidence,
        standard_ref=ref,
        remediation=remediation,
    )


def run_dockerfile_rules(df: DockerfileData) -> list[Finding]:
    findings: list[Finding] = []

    # AEG-DF-001: Unpinned FROM images
    for st in df.stages:
        img = st["image"]
        if img.lower() == "scratch":
            continue
        pinned = "@" in img or (":" in img.split("/")[-1] and not img.endswith(":latest"))
        if not pinned:
            findings.append(_df_finding(
                "AEG-DF-001", st["name"], "Base image tag not pinned", Severity.MEDIUM,
                f"FROM {img}",
                "Docker best practice: pin base image versions or digests",
                "Pin a specific version tag or SHA256 digest (e.g. python:3.12.7-slim) for reproducible builds.",
            ))

    # AEG-DF-002: Final stage runs as root
    if df.stages:
        final = df.stages[-1]
        u = final["user"]
        if u is None or u.split(":")[0].lower() in {"root", "0"}:
            shown = "no USER instruction in final stage" if u is None else f"USER {u}"
            findings.append(_df_finding(
                "AEG-DF-002", final["name"], "Container image defaults to root user", Severity.HIGH,
                shown,
                CIS + "Ensure that a user for the container has been created",
                "Create a dedicated non-root user and add 'USER appuser' before ENTRYPOINT/CMD.",
            ))

    # Instruction-level checks per stage
    for st in df.stages:
        sname = st["name"]
        secret_keys: list[str] = []
        for ins in st["instructions"]:
            if ins.op == "ADD":
                src = ins.args.split()[0] if ins.args.split() else ""
                is_url = src.startswith(("http://", "https://"))
                findings.append(_df_finding(
                    "AEG-DF-003", f"{sname}-L{ins.line}",
                    "ADD fetches remote URL" if is_url else "ADD used instead of COPY",
                    Severity.HIGH if is_url else Severity.LOW,
                    f"line {ins.line}: ADD {ins.args[:80]}",
                    CIS + "Ensure COPY is used instead of ADD in Dockerfiles",
                    "Use COPY for local files, or curl/wget with checksum verification for remote downloads.",
                ))
            elif ins.op == "RUN":
                if PIPE_TO_SHELL_RE.search(ins.args):
                    findings.append(_df_finding(
                        "AEG-DF-004", f"{sname}-L{ins.line}",
                        "Remote script piped directly to shell",
                        Severity.HIGH,
                        f"line {ins.line}: {ins.args[:90]}",
                        "Supply-chain security: verify checksums before executing downloaded scripts",
                        "Download the artifact, verify its SHA256 checksum or GPG signature, then execute it.",
                    ))
                if APT_INSTALL_RE.search(ins.args) and not APT_CLEAN_RE.search(ins.args):
                    findings.append(_df_finding(
                        "AEG-DF-006", f"{sname}-L{ins.line}",
                        "apt-get install without cleaning apt lists",
                        Severity.LOW,
                        f"line {ins.line}: apt-get install without removing /var/lib/apt/lists/*",
                        "Docker best practice: minimize image size and attack surface",
                        "Add '&& rm -rf /var/lib/apt/lists/*' in the same RUN layer.",
                    ))
                if SUDO_RE.search(ins.args):
                    findings.append(_df_finding(
                        "AEG-DF-006", f"{sname}-L{ins.line}-sudo",
                        "sudo installed or invoked in Dockerfile",
                        Severity.MEDIUM,
                        f"line {ins.line}: sudo usage in RUN",
                        CIS + "Ensure setuid/setgid binaries and sudo are avoided in containers",
                        "Remove sudo; run build steps as root before switching to a non-root USER.",
                    ))
            elif ins.op in {"ENV", "ARG"}:
                key, sep, val = ins.args.partition("=")
                if not sep and " " in ins.args:
                    key, _, val = ins.args.partition(" ")
                k = key.strip()
                v = val.strip().strip('"\'')
                if v and not v.startswith("$") and (
                    SECRET_KEY.search(k) or any(rx.search(v) for _, rx in SECRET_VALUE_PATTERNS)
                ):
                    secret_keys.append(k)

        if secret_keys:
            findings.append(_df_finding(
                "AEG-DF-005", sname,
                "Hardcoded secret or token in Dockerfile ENV/ARG",
                Severity.HIGH,
                "keys with literal values: " + ", ".join(dict.fromkeys(secret_keys)) + " (values hidden)",
                "OWASP Docker Security Cheat Sheet: never bake secrets into image layers",
                "Use BuildKit secret mounts (--mount=type=secret) at build time or inject secrets at runtime.",
            ))

    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.service, f.rule_id))
