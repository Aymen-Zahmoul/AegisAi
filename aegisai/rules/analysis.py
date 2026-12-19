"""Deterministic analysis on top of findings: attack paths and a risk score.

These do not need an LLM, so they work instantly and never hallucinate."""
from __future__ import annotations

from aegisai.models import SEVERITY_ORDER, Finding, Severity

WEIGHTS = {Severity.CRITICAL: 25, Severity.HIGH: 12, Severity.MEDIUM: 5, Severity.LOW: 1}

# (rule ids that must all hit the same service, title, severity, explanation)
CHAINS = [
    ({"AEG-003", "AEG-001"}, "Container escape to the host via the Docker socket", Severity.CRITICAL,
     "If '{s}' is compromised, the attacker controls Docker and can start a privileged container to take over the host."),
    ({"AEG-002", "AEG-007"}, "Full host access (privileged + host network)", Severity.CRITICAL,
     "'{s}' has almost no isolation from the host: it can reach host services and, being privileged, the host itself."),
    ({"AEG-004", "AEG-006"}, "Reachable service with a plaintext secret", Severity.HIGH,
     "'{s}' is published on all interfaces and its credentials sit in the Compose file: anyone on the network can try them."),
    ({"AEG-005", "AEG-001"}, "Privilege escalation through capabilities and root", Severity.HIGH,
     "'{s}' may run as root with dangerous capabilities, which makes breaking out of the container much easier."),
    ({"AEG-010", "AEG-001"}, "Host files exposed to a root container", Severity.HIGH,
     "'{s}' mounts a sensitive host directory and may run as root: it can read or change system files."),
]


def find_chains(findings: list[Finding]) -> list[dict]:
    by_service: dict[str, dict[str, Finding]] = {}
    for f in findings:
        by_service.setdefault(f.service, {})[f.rule_id] = f
    out = []
    for service, rules in by_service.items():
        for need, title, severity, text in CHAINS:
            if need <= rules.keys():
                out.append({
                    "service": service,
                    "title": title,
                    "severity": severity.value,
                    "finding_ids": sorted(rules[r].id for r in need),
                    "explanation": text.format(s=service),
                })
    out.sort(key=lambda c: (SEVERITY_ORDER[Severity(c["severity"])], c["service"]))
    return out


def risk_score(findings: list[Finding]) -> dict:
    """100 minus a penalty per finding, floored at 0."""
    score = max(0, 100 - sum(WEIGHTS[f.severity] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"score": score, "grade": grade}
