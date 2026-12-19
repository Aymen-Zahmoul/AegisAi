from pathlib import Path

from aegisai import sandbox
from aegisai.autofix import harden

LAB = Path(__file__).parent.parent / "lab"
INSECURE = (LAB / "docker-compose.insecure.yml").read_text(encoding="utf-8")
SECURE = (LAB / "docker-compose.secure.yml").read_text(encoding="utf-8")


class _Done:  # minimal stand-in for subprocess.CompletedProcess
    returncode = 0
    stdout = ""
    stderr = ""


def _fake_docker(monkeypatch):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        return _Done()

    monkeypatch.setattr(sandbox.subprocess, "run", run)
    return calls


def test_file_with_host_access_is_refused_and_nothing_is_started(monkeypatch):
    calls = _fake_docker(monkeypatch)
    result = sandbox.test_compose_sandbox(INSECURE, start_containers=True)
    assert result["blocked"] is True and result["started"] is False
    assert {"AEG-002:worker", "AEG-003:web"} <= set(result["blocking"])
    assert "not a security sandbox" in result["error"]
    assert not any("up" in c or "down" in c for c in calls)  # docker never asked to run anything


def test_validation_only_does_not_need_the_guard(monkeypatch):
    calls = _fake_docker(monkeypatch)
    result = sandbox.test_compose_sandbox(INSECURE, start_containers=False)
    assert result["valid"] is True and result["started"] is False and "blocked" not in result
    assert not any("up" in c for c in calls)


def test_hardened_copy_with_remaining_secret_is_refused(monkeypatch):
    calls = _fake_docker(monkeypatch)
    result = sandbox.test_compose_sandbox(harden(INSECURE)["yaml"], start_containers=True)
    assert result["blocked"] is True and "AEG-006:db" in result["blocking"]
    assert not any("up" in c or "down" in c for c in calls)


def test_secure_compose_is_allowed_to_start(monkeypatch):
    calls = _fake_docker(monkeypatch)
    result = sandbox.test_compose_sandbox(SECURE, start_containers=True)
    assert result["started"] is True and "blocked" not in result
    assert any("up" in c for c in calls) and any("down" in c for c in calls)  # and it is cleaned up
