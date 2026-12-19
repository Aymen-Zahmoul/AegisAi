import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from aegisai.collectors.compose import collect_compose
from aegisai.rules.analysis import find_chains, risk_score
from aegisai.rules.compose_rules import run_all
from aegisai.server import Handler

LAB = Path(__file__).parent.parent / "lab"


def _findings(path):
    return run_all(collect_compose(path))


def test_attack_paths_on_insecure_lab():
    chains = find_chains(_findings(LAB / "docker-compose.insecure.yml"))
    assert {(c["service"], c["title"]) for c in chains} == {
        ("web", "Container escape to the host via the Docker socket"),
        ("db", "Reachable service with a plaintext secret"),
        ("worker", "Full host access (privileged + host network)"),
        ("worker", "Privilege escalation through capabilities and root"),
    }
    assert chains[0]["severity"] == "critical"


def test_risk_score_and_grade():
    assert risk_score(_findings(LAB / "docker-compose.insecure.yml")) == {"score": 0, "grade": "F"}
    assert risk_score(_findings(LAB / "docker-compose.secure.yml")) == {"score": 100, "grade": "A"}


def test_new_rules_detect_namespaces_mounts_and_disabled_confinement(tmp_path):
    f = tmp_path / "c.yml"
    f.write_text(
        'services:\n  a:\n    image: x:1\n    user: "1000"\n    pid: host\n    ipc: host\n'
        '    volumes:\n      - /etc:/hostetc:ro\n      - ./data:/data\n'
        '    security_opt:\n      - seccomp=unconfined\n      - apparmor:unconfined\n',
        encoding="utf-8",
    )
    got = {x.rule_id: x for x in _findings(f)}
    assert set(got) == {"AEG-009", "AEG-010", "AEG-011"}
    assert "pid: host" in got["AEG-009"].evidence and "ipc: host" in got["AEG-009"].evidence
    assert "/etc:/hostetc:ro" in got["AEG-010"].evidence and "./data" not in got["AEG-010"].evidence


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # no Ollama here
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_port
    httpd.shutdown()


def _call(port, method, path, payload=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, json.dumps(payload) if payload is not None else None,
                 {"Content-Type": "application/json"})
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, json.loads(body)


def test_models_endpoint_when_ollama_is_down(server):
    status, data = _call(server, "GET", "/api/models")
    assert status == 200 and data["running"] is False and data["models"] == []
    assert any(r["name"] == "qwen2.5:7b" for r in data["recommended"])


def test_pull_rejects_bad_model_names(server):
    assert _call(server, "POST", "/api/pull", {"model": "x; rm -rf /"})[0] == 400
    assert _call(server, "POST", "/api/pull", {"nope": 1})[0] == 400


def test_scan_result_includes_risk_and_chains(server):
    compose = (LAB / "docker-compose.insecure.yml").read_text(encoding="utf-8")
    status, data = _call(server, "POST", "/api/scan", {"compose": compose, "ai": False})
    assert status == 200 and data["risk"]["grade"] == "F" and len(data["chains"]) == 4
