import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from aegisai.agent.rag import retrieve_context
from aegisai.benchmark import run_benchmark
from aegisai.collectors.compose import collect_compose
from aegisai.collectors.docker_live import parse_inspect_json
from aegisai.collectors.dockerfile import parse_dockerfile_text
from aegisai.collectors.k8s import parse_k8s_text
from aegisai.collectors.telemetry import detect_anomalies, parse_pair_mb
from aegisai.history import (
    add_chat_message,
    clear_chat_messages,
    clear_history,
    get_cached_ai,
    list_chat_messages,
    list_container_metrics,
    list_history,
    record_container_metric,
    record_scan,
    set_cached_ai,
)
from aegisai.reports.pdf import render_pdf
from aegisai.reports.sarif import render_sarif
from aegisai.rules.compose_rules import run_all
from aegisai.rules.dockerfile_rules import run_dockerfile_rules
from aegisai.rules.env_rules import parse_env_text, run_env_rules
from aegisai.sandbox import simulate_blast_radius, test_compose_sandbox
from aegisai.server import Handler
from aegisai.services.scanner import scan_rules_only
from aegisai.system_info import recommend_for_pc


def test_modern_cyber_rules_aeg012_to_aeg015(tmp_path):
    compose = tmp_path / "docker-compose.yml"
    compose.write_text(
        """
services:
  app:
    image: python:3.12-slim
    user: "1000:1000"
    userns_mode: host
    cgroup: host
    devices:
      - /dev/sda:/dev/sda
    volumes:
      - /root/.ssh:/root/.ssh:ro
    environment:
      DATABASE_URL: postgres://admin:supersecret@db:5432/app
      GITHUB_HANDLE: ghp_1234567890abcdefghij1234567890
""",
        encoding="utf-8",
    )
    findings = run_all(collect_compose(compose))
    by_rule = {f.rule_id: f for f in findings}
    assert {"AEG-012", "AEG-013", "AEG-014", "AEG-015"} <= set(by_rule)
    assert "supersecret" not in by_rule["AEG-013"].evidence
    assert "ghp_" not in by_rule["AEG-013"].evidence


def test_history_store_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISAI_DB", str(tmp_path / "hist.db"))
    record_scan("app/compose.yml", 2, {"score": 88, "grade": "B"}, {"critical": 0, "high": 1, "medium": 0, "low": 0}, ["AEG-004:db"])
    items = list_history()
    assert len(items) == 1
    assert items[0]["source"] == "app/compose.yml"
    assert items[0]["grade"] == "B"
    clear_history()
    assert list_history() == []


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISAI_DB", str(tmp_path / "srv.db"))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_port
    httpd.shutdown()


def _call(port, method, path, payload=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(
        method,
        path,
        json.dumps(payload) if payload is not None else None,
        {"Content-Type": "application/json"} if payload is not None else {},
    )
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, json.loads(body)


def test_workspace_and_history_endpoints(server):
    files = [
        {"path": "a/docker-compose.yml", "content": 'services:\n  web:\n    image: nginx:1.27\n    user: "101:101"\n'},
        {"path": "b/not-compose.yml", "content": "hello: world\n"},
    ]
    status, ws = _call(server, "POST", "/api/scan-workspace", {"files": files})
    assert status == 200
    assert ws["files_scanned"] == 1
    assert ws["files_skipped"] == 1
    assert ws["risk"]["grade"] == "A"

    status, hist = _call(server, "GET", "/api/history")
    assert status == 200 and len(hist["items"]) == 1

    status, cleared = _call(server, "DELETE", "/api/history")
    assert status == 200 and cleared["ok"] is True


def test_dockerfile_rules_and_sarif_export():
    df = """
FROM ubuntu:latest
ARG API_TOKEN=ghp_1234567890abcdefghij1234567890
ADD https://example.com/install.sh /tmp/install.sh
RUN apt-get update && apt-get install -y curl && curl -sSL https://example.com/x.sh | bash
"""
    asset, df_data = parse_dockerfile_text(df, source="Dockerfile")
    findings = run_dockerfile_rules(df_data)
    rule_ids = {f.rule_id for f in findings}
    assert {"AEG-DF-001", "AEG-DF-002", "AEG-DF-003", "AEG-DF-004", "AEG-DF-005", "AEG-DF-006"} <= rule_ids
    assert "ghp_" not in " ".join(f.evidence for f in findings)

    sarif = json.loads(render_sarif("Dockerfile", findings))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)


def test_vendored_anime_is_served(server):
    conn = http.client.HTTPConnection("127.0.0.1", server, timeout=10)
    conn.request("GET", "/vendor/anime.umd.min.js")
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    assert resp.status == 200 and len(body) > 10000


def test_scan_stream_returns_ndjson_rules_and_ai(server):
    conn = http.client.HTTPConnection("127.0.0.1", server, timeout=10)
    conn.request(
        "POST",
        "/api/scan-stream",
        json.dumps({"compose": 'services:\n  web:\n    image: nginx:latest\n', "ai": False}),
        {"Content-Type": "application/json"},
    )
    resp = conn.getresponse()
    lines = [json.loads(ln) for ln in resp.read().decode("utf-8").splitlines() if ln.strip()]
    conn.close()
    assert resp.status == 200
    assert lines[0]["type"] == "rules"
    assert lines[0]["data"]["kind"] == "compose"


def test_live_docker_inspect_parser():
    sample = json.dumps([
        {
            "Name": "/leaky_db",
            "Config": {"Image": "postgres:latest", "User": "", "Env": ["POSTGRES_PASSWORD=secret"]},
            "HostConfig": {
                "Privileged": True,
                "PortBindings": {"5432/tcp": [{"HostIp": "0.0.0.0", "HostPort": "5432"}]},
                "NetworkMode": "default",
            },
            "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True}],
        }
    ])
    asset = parse_inspect_json(sample)
    findings = run_all(asset)
    ids = {f.rule_id for f in findings}
    assert {"AEG-001", "AEG-002", "AEG-003", "AEG-004", "AEG-006", "AEG-008"} <= ids


def test_lab_benchmark_passes():
    report = run_benchmark(Path(__file__).parent.parent / "lab", use_ai=False)
    assert report["precision"] == 1.0 and report["recall"] == 1.0
    assert report["false_positives"] == 0 and report["false_negatives"] == 0


def test_rag_and_semantic_cache(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISAI_DB", str(tmp_path / "cache.db"))
    findings = run_all(collect_compose(Path(__file__).parent.parent / "lab" / "docker-compose.insecure.yml"))
    refs = retrieve_context(findings, limit=3)
    assert len(refs) == 3
    assert all("guidance" in r and "ref" in r for r in refs)

    set_cached_ai("k1", '{"summary":"cached","priorities":[]}')
    assert get_cached_ai("k1") == '{"summary":"cached","priorities":[]}'


def test_blast_radius_and_sandbox_endpoint(server):
    insecure = run_all(collect_compose(Path(__file__).parent.parent / "lab" / "docker-compose.insecure.yml"))
    br = simulate_blast_radius(insecure)
    assert br["level"] == "critical"
    assert br["host_escape"] is True and br["credential_theft"] is True

    secure = run_all(collect_compose(Path(__file__).parent.parent / "lab" / "docker-compose.secure.yml"))
    assert simulate_blast_radius(secure)["level"] == "low"

    status, res = _call(server, "POST", "/api/sandbox", {"compose": "services:\n  web:\n    image: nginx:1.27\n", "start": False})
    assert status == 200 and "docker_available" in res

    insecure_yaml = (Path(__file__).parent.parent / "lab" / "docker-compose.insecure.yml").read_text(encoding="utf-8")
    blocked = test_compose_sandbox(insecure_yaml, start_containers=True)
    assert blocked["started"] is False and blocked["blocked"] is True
    assert "AEG-002:worker" in blocked["blocking"]


def test_system_recommendation_and_models_endpoint(server):
    rec = recommend_for_pc()
    assert rec["recommended_model"] in {"llama3.2:3b", "qwen2.5:7b", "llama3.1:8b"}
    assert rec["cpus"] >= 1

    status, models = _call(server, "GET", "/api/models")
    assert status == 200 and "system" in models
    assert models["system"]["recommended_model"] in {"llama3.2:3b", "qwen2.5:7b", "llama3.1:8b"}


def test_pdf_export_and_telemetry_history(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISAI_DB", str(tmp_path / "tel.db"))
    asset = collect_compose(Path(__file__).parent.parent / "lab" / "docker-compose.insecure.yml")
    findings = run_all(asset)
    pdf = render_pdf(asset, findings, None)
    assert pdf.startswith(b"%PDF-1.4") and b"%%EOF" in pdf

    rx, tx = parse_pair_mb("12.5MiB / 2.0MiB")
    assert rx == 12.5 and tx == 2.0

    record_container_metric({"name": "web", "cpu_pct": 5.0, "mem_mb": 40.0, "net_rx_mb": 1.0, "net_tx_mb": 1.0, "pids": 10})
    hist = list_container_metrics("web")
    assert len(hist) == 1
    alerts = detect_anomalies({"name": "web", "cpu_pct": 92.0, "mem_mb": 40.0, "net_rx_mb": 40.0, "net_tx_mb": 30.0, "pids": 35}, hist)
    assert any("CPU" in a for a in alerts) and any("debit" in a for a in alerts) and any("PID" in a for a in alerts)


def test_k8s_manifest_env_audit_and_profiles(server):
    k8s = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: app
          image: myapp:latest
          securityContext:
            privileged: true
"""
    asset = parse_k8s_text(k8s, source="deploy.yml")
    ids = {f.rule_id for f in run_all(asset)}
    assert {"AEG-001", "AEG-002", "AEG-007", "AEG-008"} <= ids

    env_asset = parse_env_text("DB_PASSWORD=admin123\nGITHUB_TOKEN=ghp_1234567890abcdefghij1234567890\n")
    env_ids = {f.rule_id for f in run_env_rules(env_asset, gitignore_text="node_modules/\n")}
    assert {"AEG-ENV-001", "AEG-ENV-002", "AEG-ENV-003"} == env_ids

    prod_res, _, _ = scan_rules_only("services:\n  web:\n    image: nginx:latest\n    ports:\n      - '8080:80'\n", save_history=False, profile="prod")
    dev_res, _, _ = scan_rules_only("services:\n  web:\n    image: nginx:latest\n    ports:\n      - '8080:80'\n", save_history=False, profile="dev", ignored_ids=["AEG-001:web"])
    assert len(prod_res["findings"]) == 3
    assert len(dev_res["findings"]) == 0 and dev_res["ignored_count"] == 3

    status, cve = _call(server, "POST", "/api/cve-scan", {"images": ["nginx:1.27"]})
    assert status == 200 and "available" in cve


def test_ai_page_and_chat_history(server, tmp_path, monkeypatch):
    monkeypatch.setenv("AEGISAI_DB", str(tmp_path / "chat.db"))
    conn = http.client.HTTPConnection("127.0.0.1", server, timeout=10)
    conn.request("GET", "/ai")
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    assert resp.status == 200 and b"AegisAI Assistant" in body

    add_chat_message("user", "Create hardened redis", "")
    add_chat_message("assistant", "Here is a hardened Redis service.", "services:\n  redis:\n    image: redis:7.4\n")
    status, data = _call(server, "GET", "/api/ai/chat")
    assert status == 200 and len(data["messages"]) == 2
    assert data["messages"][1]["yaml_snippet"].startswith("services:")

    status, cleared = _call(server, "DELETE", "/api/ai/chat")
    assert status == 200 and cleared["ok"] is True
    assert list_chat_messages() == []
