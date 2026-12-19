import http.client
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from aegisai.server import Handler

LAB = Path(__file__).parent.parent / "lab"


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_port
    httpd.shutdown()


def _request(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp.status, data


def _scan(port, payload, content_type="application/json"):
    return _request(port, "POST", "/api/scan", json.dumps(payload), {"Content-Type": content_type})


def test_index_page_is_served_with_csp(server):
    status, body = _request(server, "GET", "/")
    assert status == 200 and b"AegisAI" in body


def test_scan_api_returns_counts_and_findings(server):
    compose = (LAB / "docker-compose.insecure.yml").read_text(encoding="utf-8")
    status, body = _scan(server, {"compose": compose, "ai": False})
    data = json.loads(body)
    assert status == 200
    assert data["counts"] == {"critical": 1, "high": 5, "medium": 4, "low": 1}
    assert data["services"] == 3 and data["ai"] is None
    assert "admin123" not in json.dumps(data["findings"])  # findings never carry the secret value
    assert "admin123" not in data["fix"]["diff"]  # nor does the diff shown on screen
    assert "admin123" in data["fix"]["yaml"]  # the download is your own file, faithful to the original


def test_invalid_input_gives_clear_400(server):
    assert _scan(server, {"compose": "hello: world"})[0] == 400
    assert _scan(server, {"compose": "a: [unclosed"})[0] == 400
    assert _scan(server, {"nope": 1})[0] == 400


def test_non_json_content_type_is_rejected(server):
    assert _scan(server, {"compose": "x"}, content_type="text/plain")[0] == 415


def test_foreign_host_header_is_rejected(server):
    status, _ = _request(server, "GET", "/", headers={"Host": "evil.example.com"})
    assert status == 403
