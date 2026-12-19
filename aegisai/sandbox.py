"""Container sandbox validation and blast-radius simulation (safe, ephemeral)."""
from __future__ import annotations

import secrets
import subprocess
import tempfile
from pathlib import Path

import yaml

from aegisai.collectors.compose import collect_compose
from aegisai.models import Finding, Severity
from aegisai.rules.compose_rules import run_all

# Rules that give a container access to the host. A Compose project name is NOT isolation:
# starting such a file would run those privileges on this machine.
HOST_ACCESS_RULES = {"AEG-002", "AEG-003", "AEG-005", "AEG-007", "AEG-009", "AEG-010", "AEG-011", "AEG-012", "AEG-014", "AEG-015"}


def _blocking_findings(yaml_text: str) -> list[str]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "compose.yml"
        path.write_text(yaml_text, encoding="utf-8")
        findings = run_all(collect_compose(path))
    return sorted({
        f.id for f in findings
        if f.severity in {Severity.CRITICAL, Severity.HIGH} or f.rule_id in HOST_ACCESS_RULES
    })


def simulate_blast_radius(findings: list[Finding]) -> dict:
    """Summarize the practical impact if a container in this stack is compromised."""
    ids = {f.rule_id for f in findings}
    host_escape = bool(ids & {"AEG-002", "AEG-003", "AEG-005", "AEG-009", "AEG-010", "AEG-011", "AEG-014", "AEG-015"})
    credential_theft = bool(ids & {"AEG-006", "AEG-012", "AEG-013"})
    network_pivot = bool(ids & {"AEG-004", "AEG-007"})
    root_exec = "AEG-001" in ids

    level = "low"
    if host_escape:
        level = "critical"
    elif credential_theft or network_pivot:
        level = "high"
    elif root_exec:
        level = "medium"

    return {
        "level": level,
        "host_escape": host_escape,
        "credential_theft": credential_theft,
        "network_pivot": network_pivot,
        "root_execution": root_exec,
    }


def test_compose_sandbox(yaml_text: str, start_containers: bool = False) -> dict:
    """Validate a Compose file with `docker compose config`, and optionally start & tear down in an isolated project."""
    if start_containers:
        try:
            blocking = _blocking_findings(yaml_text)
        except (ValueError, yaml.YAMLError):
            blocking = ["file could not be analyzed"]
        if blocking:
            return {
                "docker_available": True, "valid": True, "started": False, "blocked": True, "blocking": blocking,
                "error": "Refused to start: this file has critical/high or host-access findings ("
                         + ", ".join(blocking)
                         + "). A Compose project is not a security sandbox. Run 'aegisai fix' first, then try again.",
            }

    project = f"aegisai-sbx-{secrets.token_hex(4)}"
    with tempfile.TemporaryDirectory() as tmp:
        compose_path = Path(tmp) / "docker-compose.yml"
        compose_path.write_text(yaml_text, encoding="utf-8")
        base_cmd = ["docker", "compose", "-p", project, "-f", str(compose_path)]

        try:
            cfg = subprocess.run([*base_cmd, "config", "--quiet"], capture_output=True, text=True, timeout=15)
        except FileNotFoundError:
            return {"docker_available": False, "valid": None, "error": "Docker CLI not found on PATH."}
        except subprocess.TimeoutExpired:
            return {"docker_available": False, "valid": None, "error": "docker compose config timed out."}

        if cfg.returncode != 0:
            return {
                "docker_available": True,
                "valid": False,
                "started": False,
                "error": (cfg.stderr or cfg.stdout).strip() or "Invalid Compose configuration.",
            }

        if not start_containers:
            return {"docker_available": True, "valid": True, "started": False, "containers": []}

        try:
            up = subprocess.run(
                [*base_cmd, "up", "-d", "--no-build"],
                capture_output=True,
                text=True,
                timeout=60,
            )
            ps = subprocess.run([*base_cmd, "ps", "-a", "--format", "json"], capture_output=True, text=True, timeout=15)
            return {
                "docker_available": True,
                "valid": True,
                "started": up.returncode == 0,
                "output": (up.stdout or up.stderr).strip(),
                "ps": ps.stdout.strip(),
            }
        except subprocess.TimeoutExpired:
            return {"docker_available": True, "valid": True, "started": False, "error": "Sandbox startup timed out."}
        finally:
            subprocess.run([*base_cmd, "down", "--remove-orphans", "--volumes"], capture_output=True, text=True, timeout=30)


test_compose_sandbox.__test__ = False
