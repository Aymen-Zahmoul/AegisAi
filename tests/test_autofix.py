from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from aegisai.autofix import harden
from aegisai.cli import app
from aegisai.collectors.compose import collect_compose
from aegisai.rules.compose_rules import run_all

LAB = Path(__file__).parent.parent / "lab"
INSECURE = (LAB / "docker-compose.insecure.yml").read_text(encoding="utf-8")


def test_hardening_removes_the_dangerous_settings():
    result = harden(INSECURE)
    data = yaml.safe_load(result["yaml"])["services"]
    assert "privileged" not in data["worker"]
    assert "network_mode" not in data["worker"]
    assert "cap_add" not in data["worker"]
    assert "volumes" not in data["web"]  # the only volume was the Docker socket
    assert data["db"]["ports"] == ["127.0.0.1:5432:5432"]
    assert data["web"]["ports"] == ["8080:80"]  # public web port left to the human


def test_score_after_is_measured_by_scanning_the_result():
    result = harden(INSECURE)
    assert result["risk_after"] == {"score": 67, "grade": "C"}
    assert result["remaining"] == 6  # 3 x root user, web port, db secret, web image tag
    assert "-    privileged: true" in result["diff"]
    assert "+" in result["diff"] and "127.0.0.1:5432:5432" in result["diff"]


def test_hardened_output_has_no_critical_or_docker_socket_findings(tmp_path):
    f = tmp_path / "h.yml"
    f.write_text(harden(INSECURE)["yaml"], encoding="utf-8")
    ids = {x.rule_id for x in run_all(collect_compose(f))}
    assert not ids & {"AEG-002", "AEG-003", "AEG-005", "AEG-007"}


def test_secure_file_needs_no_change():
    assert harden((LAB / "docker-compose.secure.yml").read_text(encoding="utf-8"))["applied"] == []


def test_not_a_compose_file_is_rejected():
    with pytest.raises(ValueError):
        harden("hello: world")


def test_cli_fix_writes_a_copy_and_never_overwrites_the_original(tmp_path):
    src = tmp_path / "c.yml"
    src.write_text(INSECURE, encoding="utf-8")
    runner = CliRunner()
    ok = runner.invoke(app, ["fix", str(src), "-o", str(tmp_path / "hardened.yml")])
    assert ok.exit_code == 0 and (tmp_path / "hardened.yml").exists()
    assert src.read_text(encoding="utf-8") == INSECURE
    bad = runner.invoke(app, ["fix", str(src), "-o", str(src)])
    assert bad.exit_code != 0 and src.read_text(encoding="utf-8") == INSECURE
