"""Deterministic security checks for .env files and .gitignore hygiene."""
from __future__ import annotations

import re

from aegisai.models import SEVERITY_ORDER, Asset, Finding, Service, Severity
from aegisai.rules.compose_rules import SECRET_KEY, SECRET_VALUE_PATTERNS

WEAK_DEFAULTS = {
    "admin", "admin123", "root", "password", "pass", "123456", "12345678",
    "changeme", "secret", "test", "qwerty", "postgres", "letmein",
}


def is_env_text(text: str, source: str = "") -> bool:
    """Return True if text looks like a dotenv file (and not YAML)."""
    name = source.lower()
    if name.endswith(".env") or "/.env" in name or "\\.env" in name or name == ".env":
        return True
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not lines:
        return False
    return all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=", ln) for ln in lines[:10])


def parse_env_text(text: str, source: str = ".env") -> Asset:
    env: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        env[k.strip()] = v.strip().strip('"\'')
    return Asset(source=source, services=[Service(name="env", environment=env)])


def run_env_rules(asset: Asset, gitignore_text: str | None = None) -> list[Finding]:
    """Audit .env key/value pairs for weak defaults, embedded tokens, and .gitignore omission."""
    findings: list[Finding] = []
    env = asset.services[0].environment if asset.services else {}

    weak_keys: list[str] = []
    token_keys: list[str] = []
    for k, v in env.items():
        if not v or v.startswith("$"):
            continue
        if v.lower() in WEAK_DEFAULTS and (SECRET_KEY.search(k) or "USER" not in k.upper()):
            weak_keys.append(k)
        elif any(rx.search(v) for _, rx in SECRET_VALUE_PATTERNS):
            token_keys.append(k)

    if weak_keys:
        findings.append(Finding(
            id="AEG-ENV-001:env",
            rule_id="AEG-ENV-001",
            title="Weak or default credential in .env file",
            severity=Severity.HIGH,
            service="env",
            evidence="keys with weak/default values: " + ", ".join(weak_keys) + " (values hidden)",
            standard_ref="OWASP Secrets Management Cheat Sheet",
            remediation="Replace default passwords with strong randomly generated secrets (e.g. openssl rand -base64 32).",
        ))

    if token_keys:
        findings.append(Finding(
            id="AEG-ENV-002:env",
            rule_id="AEG-ENV-002",
            title="Sensitive token or credential URL in .env file",
            severity=Severity.MEDIUM,
            service="env",
            evidence="keys matching token/URL patterns: " + ", ".join(token_keys) + " (values hidden)",
            standard_ref="OWASP Secrets Management Cheat Sheet",
            remediation="Ensure .env is never committed to Git and rotate tokens regularly.",
        ))

    if gitignore_text is not None:
        ignored = any(
            ln.strip() in {".env", "*.env", ".env*", ".env.*"}
            for ln in gitignore_text.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )
        if not ignored:
            findings.append(Finding(
                id="AEG-ENV-003:env",
                rule_id="AEG-ENV-003",
                title=".env file is not listed in .gitignore",
                severity=Severity.HIGH,
                service="env",
                evidence=".gitignore does not ignore .env",
                standard_ref="OWASP Secrets Management Cheat Sheet",
                remediation="Add '.env' and '.env.*' to .gitignore before committing.",
            ))

    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.service, f.rule_id))
