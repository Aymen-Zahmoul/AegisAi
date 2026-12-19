import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from aegisai.agent.advisor import AIUnavailable, analyze, build_payload, parse_response, redact
from aegisai.collectors.compose import collect_compose
from aegisai.models import Severity
from aegisai.rules.compose_rules import run_all

LAB = Path(__file__).parent.parent / "lab"


def _pairs(findings):
    return {(f.service, f.rule_id) for f in findings}


def test_insecure_lab_detects_exactly_the_expected_issues():
    findings = run_all(collect_compose(LAB / "docker-compose.insecure.yml"))
    assert _pairs(findings) == {
        ("web", "AEG-001"), ("web", "AEG-003"), ("web", "AEG-004"), ("web", "AEG-008"),
        ("db", "AEG-001"), ("db", "AEG-004"), ("db", "AEG-006"),
        ("worker", "AEG-001"), ("worker", "AEG-002"), ("worker", "AEG-005"), ("worker", "AEG-007"),
    }


def test_secure_lab_has_no_findings():
    assert run_all(collect_compose(LAB / "docker-compose.secure.yml")) == []


def test_findings_sorted_most_severe_first_and_have_evidence():
    findings = run_all(collect_compose(LAB / "docker-compose.insecure.yml"))
    assert findings[0].severity == Severity.CRITICAL
    assert all(f.evidence for f in findings)


def test_database_port_is_high_but_web_port_is_medium():
    by_id = {f.id: f for f in run_all(collect_compose(LAB / "docker-compose.insecure.yml"))}
    assert by_id["AEG-004:db"].severity == Severity.HIGH
    assert by_id["AEG-004:web"].severity == Severity.MEDIUM


def test_secret_value_never_leaves_the_machine():
    asset = collect_compose(LAB / "docker-compose.insecure.yml")
    findings = run_all(asset)
    assert "admin123" not in build_payload(asset, findings)
    assert "admin123" not in " ".join(f.evidence for f in findings)
    assert "admin123" not in redact("POSTGRES_PASSWORD=admin123")


def test_invented_finding_ids_are_dropped():
    findings = run_all(collect_compose(LAB / "docker-compose.insecure.yml"))
    text = 'Here: {"summary":"s","priorities":[{"finding_ids":["AEG-002:worker","FAKE:x"],"risk":"critical","why":"w","fix":"f"},{"finding_ids":["FAKE:y"],"risk":"low","why":"w","fix":"f"}]}'
    analysis = parse_response(text, findings)
    assert len(analysis.priorities) == 1
    assert analysis.priorities[0].finding_ids == ["AEG-002:worker"]


def test_non_json_model_output_is_rejected():
    with pytest.raises(ValueError):
        parse_response("sorry, I cannot help", [])


def test_not_a_compose_file_is_rejected(tmp_path):
    bad = tmp_path / "x.yml"
    bad.write_text("hello: world\n", encoding="utf-8")
    with pytest.raises(ValueError):
        collect_compose(bad)


# ---- local model (Ollama) tests, using a fake Ollama server ----

def _fake_ollama(monkeypatch, reply_content=None, status=200):
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            seen["path"] = self.path
            seen["body"] = json.loads(body)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            if status == 200:
                self.wfile.write(json.dumps({"message": {"content": reply_content}}).encode())
            else:
                self.wfile.write(b'{"error":"model not found"}')

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OLLAMA_HOST", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("AEGISAI_CACHE", "0")
    monkeypatch.delenv("AEGISAI_PROVIDER", raising=False)
    monkeypatch.delenv("AEGISAI_MODEL", raising=False)
    return server, seen


def test_ollama_end_to_end_normalizes_and_filters(monkeypatch):
    asset = collect_compose(LAB / "docker-compose.insecure.yml")
    findings = run_all(asset)
    reply = json.dumps({"summary": "Host takeover path via web.", "priorities": [
        {"finding_ids": ["AEG-003:web"], "risk": "Critical", "why": "w", "fix": "f"},  # wrong casing
        {"finding_ids": "AEG-002:worker", "risk": "HIGH", "why": "w", "fix": "f"},      # str instead of list
        {"finding_ids": ["NOPE:x"], "risk": "low", "why": "w", "fix": "f"},             # invented
    ]})
    server, seen = _fake_ollama(monkeypatch, reply)
    try:
        analysis = analyze(asset, findings, agent=False)
    finally:
        server.shutdown()
    assert seen["path"] == "/api/chat"
    assert seen["body"]["model"] == "qwen2.5:7b"
    assert seen["body"]["format"] == "json" and seen["body"]["stream"] is False
    assert "admin123" not in json.dumps(seen["body"])  # secret never sent, even to a local model
    assert [p.finding_ids for p in analysis.priorities] == [["AEG-003:web"], ["AEG-002:worker"]]
    assert analysis.priorities[0].risk == Severity.CRITICAL


def test_ollama_not_running_gives_clear_error(monkeypatch):
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:9")  # nothing listens here
    monkeypatch.setenv("AEGISAI_CACHE", "0")
    asset = collect_compose(LAB / "docker-compose.insecure.yml")
    with pytest.raises(AIUnavailable, match="Ollama"):
        analyze(asset, run_all(asset))


def test_missing_model_tells_you_how_to_pull_it(monkeypatch):
    server, _ = _fake_ollama(monkeypatch, status=404)
    asset = collect_compose(LAB / "docker-compose.insecure.yml")
    try:
        with pytest.raises(AIUnavailable, match="ollama pull qwen2.5:7b"):
            analyze(asset, run_all(asset))
    finally:
        server.shutdown()


def test_retry_once_when_model_returns_garbage(monkeypatch):
    asset = collect_compose(LAB / "docker-compose.insecure.yml")
    server, seen = _fake_ollama(monkeypatch, "not json at all")
    try:
        with pytest.raises(ValueError):
            analyze(asset, run_all(asset), agent=False)
    finally:
        server.shutdown()
    assert len(seen["body"]["messages"]) == 4  # system + user + bad reply + retry request
