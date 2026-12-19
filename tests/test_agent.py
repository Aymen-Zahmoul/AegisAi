import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from aegisai.agent.advisor import analyze
from aegisai.collectors.compose import collect_compose
from aegisai.models import Severity
from aegisai.reports.markdown import render
from aegisai.rules.compose_rules import run_all

LAB = Path(__file__).parent.parent / "lab"
INSECURE = (LAB / "docker-compose.insecure.yml").read_text(encoding="utf-8")


def _tool_call(name, **args):
    return {"message": {"role": "assistant", "content": "", "tool_calls": [{"function": {"name": name, "arguments": args}}]}}


def _final(**analysis):
    return {"message": {"role": "assistant", "content": json.dumps(analysis)}}


@pytest.fixture
def scripted_ollama(monkeypatch):
    """A fake Ollama that plays back a script of replies and records every request."""
    state = {"queue": [], "bodies": []}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            state["bodies"].append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            reply = state["queue"].pop(0)
            self.send_response(reply.get("status", 200))
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(reply.get("body", {"message": reply.get("message")})).encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("OLLAMA_HOST", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("AEGISAI_AGENT", "1")
    yield state
    server.shutdown()


def _scan():
    asset = collect_compose(LAB / "docker-compose.insecure.yml")
    return asset, run_all(asset)


def test_agent_calls_tools_and_records_its_steps(scripted_ollama):
    asset, findings = _scan()
    scripted_ollama["queue"] = [
        _tool_call("list_findings", severity="critical"),
        _tool_call("verify_fix"),
        _final(summary="Host takeover path via worker.", priorities=[
            {"finding_ids": ["AEG-002:worker"], "risk": "Critical", "why": "w", "fix": "f"},
            {"finding_ids": ["INVENTED:x"], "risk": "low", "why": "w", "fix": "f"},
        ]),
    ]
    analysis = analyze(asset, findings, source_text=INSECURE)

    assert [t["tool"] for t in analysis.trace] == ["list_findings", "verify_fix"]
    assert re.fullmatch(r"score 0 to \d+ after \d+ fixes", analysis.trace[1]["summary"])  # a real re-scan
    assert [p.finding_ids for p in analysis.priorities] == [["AEG-002:worker"]]  # invented id dropped
    assert analysis.priorities[0].risk == Severity.CRITICAL
    assert "tools" in scripted_ollama["bodies"][0]
    assert "admin123" not in json.dumps(scripted_ollama["bodies"])  # secret never reaches the model


def test_verify_fix_reports_when_the_source_is_missing(scripted_ollama):
    asset, findings = _scan()
    scripted_ollama["queue"] = [
        _tool_call("verify_fix"),
        _final(summary="s", priorities=[]),
    ]
    analysis = analyze(asset, findings)  # no source_text
    assert analysis.trace[0]["summary"] == "error: source file not available"


def test_unknown_tool_is_reported_not_executed(scripted_ollama):
    asset, findings = _scan()
    scripted_ollama["queue"] = [
        _tool_call("delete_everything"),
        _final(summary="s", priorities=[]),
    ]
    analysis = analyze(asset, findings, source_text=INSECURE)
    assert analysis.trace[0]["tool"] == "delete_everything"
    assert analysis.trace[0]["summary"].startswith("error: unknown tool")


def test_falls_back_to_single_shot_when_the_model_has_no_tools(scripted_ollama):
    asset, findings = _scan()
    scripted_ollama["queue"] = [
        {"status": 400, "body": {"error": "registry.ollama.ai/library/tiny does not support tools"}},
        _final(summary="plain answer", priorities=[{"finding_ids": ["AEG-003:web"], "risk": "high", "why": "w", "fix": "f"}]),
    ]
    analysis = analyze(asset, findings, source_text=INSECURE)
    assert analysis.summary == "plain answer" and analysis.trace == []
    assert scripted_ollama["bodies"][1].get("format") == "json"  # second request is the single-shot one


def test_agent_steps_appear_in_the_markdown_report(scripted_ollama):
    asset, findings = _scan()
    scripted_ollama["queue"] = [
        _tool_call("get_attack_paths"),
        _final(summary="s", priorities=[{"finding_ids": ["AEG-003:web"], "risk": "high", "why": "w", "fix": "f"}]),
    ]
    report = render(asset, findings, analyze(asset, findings, source_text=INSECURE))
    assert "How the agent worked" in report and "`get_attack_paths`" in report
