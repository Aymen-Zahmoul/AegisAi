"""Local web UI HTTP transport: one page and a JSON/NDJSON API. Binds to 127.0.0.1 only.

Hardening for a local server: JSON-only POST (blocks cross-site form posts),
Host header check (blocks DNS rebinding), size limit, strict CSP."""
from __future__ import annotations

import json
import re
import threading
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from aegisai.agent.advisor import AIUnavailable, analyze, list_ollama_models, ollama_host
from aegisai.agent.commander import chat_reply, plan_command
from aegisai.collectors.docker_live import DockerUnavailable
from aegisai.collectors.trivy import scan_images_cves
from aegisai.history import (
    add_chat_message,
    clear_chat_messages,
    clear_history,
    list_chat_messages,
    list_container_metrics,
    list_history,
)
from aegisai.models import AIAnalysis, Asset, Finding, Service
from aegisai.reports.markdown import render as render_markdown
from aegisai.reports.pdf import render_pdf
from aegisai.sandbox import test_compose_sandbox
from aegisai.services.scanner import (
    get_live_telemetry,
    scan_live_containers,
    scan_rules_only,
    scan_text,
    scan_workspace,
)
from aegisai.system_info import open_ollama_download, recommend_for_pc, start_ollama_daemon

INDEX = Path(__file__).parent / "ui" / "index.html"
AI_PAGE = Path(__file__).parent / "ui" / "ai.html"
VENDOR_ANIME = Path(__file__).parent / "ui" / "vendor" / "anime.umd.min.js"
MAX_BYTES = 1_000_000
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,100}$")
RECOMMENDED = [
    {"name": "llama3.2:3b", "note": "light, about 2 GB, for PCs with 8 GB RAM"},
    {"name": "qwen2.5:7b", "note": "recommended, about 4.7 GB, best balance"},
    {"name": "llama3.1:8b", "note": "about 4.9 GB, for 16 GB RAM"},
]
CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline' 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'"
)


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, body: bytes, ctype: str, extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: dict) -> None:
        self._send(status, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "").rsplit(":", 1)[0] in LOCAL_HOSTS

    def _read_json(self) -> dict | None:
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            self._json(415, {"error": "Content-Type must be application/json"})
            return None
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BYTES:
            self._json(413, {"error": "Request body is empty or larger than 1 MB"})
            return None
        try:
            payload = json.loads(self.rfile.read(length))
            if not isinstance(payload, dict):
                raise TypeError
            return payload
        except (ValueError, TypeError):
            self._json(400, {"error": "Expected a JSON object"})
            return None

    def do_GET(self) -> None:
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        if self.path in ("/", "/index.html"):
            return self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
        if self.path in ("/ai", "/ai.html"):
            return self._send(200, AI_PAGE.read_bytes(), "text/html; charset=utf-8")
        if self.path == "/vendor/anime.umd.min.js" and VENDOR_ANIME.is_file():
            return self._send(200, VENDOR_ANIME.read_bytes(), "application/javascript; charset=utf-8")
        if self.path == "/api/models":
            return self._json(200, {**list_ollama_models(), "recommended": RECOMMENDED, "system": recommend_for_pc()})
        if self.path == "/api/history":
            return self._json(200, {"items": list_history(20)})
        if self.path == "/api/ai/chat":
            return self._json(200, {"messages": list_chat_messages(60)})
        if self.path == "/api/docker-live":
            try:
                return self._json(200, scan_live_containers())
            except DockerUnavailable as exc:
                return self._json(503, {"error": str(exc)})
        if self.path == "/api/containers/telemetry":
            try:
                return self._json(200, {"containers": get_live_telemetry()})
            except DockerUnavailable as exc:
                return self._json(503, {"error": str(exc)})
        if self.path.startswith("/api/containers/telemetry/"):
            cname = self.path.split("/api/containers/telemetry/", 1)[1].split("?")[0]
            if not cname or "/" in cname:
                return self._json(400, {"error": "Invalid container name"})
            return self._json(200, {"name": cname, "history": list_container_metrics(cname, limit=40)})
        self._json(404, {"error": "not found"})

    def do_DELETE(self) -> None:
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        if self.path == "/api/history":
            clear_history()
            return self._json(200, {"ok": True})
        if self.path == "/api/ai/chat":
            clear_chat_messages()
            return self._json(200, {"ok": True})
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        if self.path == "/api/pull":
            return self._pull()
        if self.path == "/api/ollama/start":
            return self._json(200, start_ollama_daemon())
        if self.path == "/api/ollama/install":
            return self._json(200, open_ollama_download())
        if self.path == "/api/scan-stream":
            return self._scan_stream()

        payload = self._read_json()
        if payload is None:
            return
        if self.path == "/api/command":
            try:
                return self._json(200, plan_command(
                    str(payload.get("prompt") or ""),
                    str(payload.get("compose") or ""),
                    payload.get("model") or None,
                    str(payload.get("lang") or "en"),
                ))
            except (AIUnavailable, ValueError, yaml.YAMLError) as exc:
                return self._json(400, {"error": str(exc)})
        if self.path == "/api/ai/chat":
            prompt = str(payload.get("prompt") or "").strip()
            if not prompt:
                return self._json(400, {"error": "Message cannot be empty."})
            hist = list_chat_messages(20)
            msgs = [*[{"role": m["role"], "content": m["content"]} for m in hist], {"role": "user", "content": prompt}]
            try:
                res = chat_reply(
                    msgs,
                    str(payload.get("compose") or ""),
                    payload.get("model") or None,
                    str(payload.get("lang") or "en"),
                )
            except (AIUnavailable, ValueError, yaml.YAMLError) as exc:
                return self._json(400, {"error": str(exc)})
            add_chat_message("user", prompt, "")
            add_chat_message("assistant", res["reply"], res.get("compose_yaml") or "")
            return self._json(200, res)
        if self.path == "/api/export-pdf":
            src = str(payload.get("source") or "AegisAI Scan")
            svc_count = int(payload.get("services") or 0)
            asset = Asset(source=src, services=[Service(name=f"svc-{i + 1}") for i in range(svc_count)])
            findings = [Finding.model_validate(f) for f in (payload.get("findings") or [])]
            ai = AIAnalysis.model_validate(payload["ai"]) if payload.get("ai") else None
            return self._send(
                200,
                render_pdf(asset, findings, ai),
                "application/pdf",
                {"Content-Disposition": 'attachment; filename="aegisai-report.pdf"'},
            )
        if self.path == "/api/sandbox":
            text = payload.get("compose")
            if not isinstance(text, str) or not text.strip():
                return self._json(400, {"error": 'Expected JSON like {"compose": "..."}'})
            return self._json(200, test_compose_sandbox(text, start_containers=bool(payload.get("start", False))))
        if self.path == "/api/cve-scan":
            images = payload.get("images")
            if not isinstance(images, list):
                return self._json(400, {"error": 'Expected JSON like {"images": [...]}'})
            return self._json(200, scan_images_cves([str(x) for x in images]))
        if self.path == "/api/scan-workspace":
            files = payload.get("files")
            if not isinstance(files, list):
                return self._json(400, {"error": 'Expected JSON like {"files": [...]}'})
            profile = "dev" if payload.get("profile") == "dev" else "prod"
            ignored = [str(x) for x in (payload.get("ignored") or [])]
            try:
                return self._json(200, scan_workspace(files, profile=profile, ignored_ids=ignored))
            except ValueError as exc:
                return self._json(400, {"error": str(exc).splitlines()[0]})
        if self.path != "/api/scan":
            return self._json(404, {"error": "not found"})

        text = payload.get("compose")
        if not isinstance(text, str):
            return self._json(400, {"error": 'Expected JSON like {"compose": "..."}'})
        source = str(payload.get("source") or "pasted Compose file")
        profile = "dev" if payload.get("profile") == "dev" else "prod"
        ignored = [str(x) for x in (payload.get("ignored") or [])]
        try:
            return self._json(200, scan_text(
                text, bool(payload.get("ai", True)), None, payload.get("model") or None,
                source=source, profile=profile, ignored_ids=ignored,
            ))
        except yaml.YAMLError as exc:
            return self._json(400, {"error": "Invalid YAML: " + str(exc).splitlines()[0]})
        except ValueError as exc:
            return self._json(400, {"error": str(exc).splitlines()[0]})

    def _scan_stream(self) -> None:
        """Stream rule results immediately, then AI analysis as NDJSON."""
        payload = self._read_json()
        if payload is None:
            return
        text = payload.get("compose")
        if not isinstance(text, str):
            return self._json(400, {"error": 'Expected JSON like {"compose": "..."}'})
        source = str(payload.get("source") or "pasted Compose file")
        profile = "dev" if payload.get("profile") == "dev" else "prod"
        ignored = [str(x) for x in (payload.get("ignored") or [])]
        try:
            base, asset, findings = scan_rules_only(text, source, profile=profile, ignored_ids=ignored)
        except yaml.YAMLError as exc:
            return self._json(400, {"error": "Invalid YAML: " + str(exc).splitlines()[0]})
        except ValueError as exc:
            return self._json(400, {"error": str(exc).splitlines()[0]})

        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write((json.dumps({"type": "rules", "data": base}) + "\n").encode("utf-8"))
        self.wfile.flush()

        if bool(payload.get("ai", True)):
            ai, ai_error = None, None
            try:
                ai = analyze(asset, findings, None, payload.get("model") or None, text)
            except (AIUnavailable, ValueError) as exc:
                ai_error = str(exc)
            ai_dump = ai.model_dump(mode="json") if ai else None
            md = render_markdown(asset, findings, ai)
            self.wfile.write((json.dumps({"type": "ai", "ai": ai_dump, "ai_error": ai_error, "markdown": md}) + "\n").encode("utf-8"))
            self.wfile.flush()

    def _pull(self) -> None:
        """Download an Ollama model and stream its progress to the browser (NDJSON)."""
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._json(415, {"error": "Content-Type must be application/json"})
        try:
            model = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096)))["model"]
            if not isinstance(model, str) or not MODEL_RE.match(model):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self._json(400, {"error": "Invalid model name"})
        self.send_response(200)
        self.send_header("Content-Type", "application/x-ndjson")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        request = urllib.request.Request(
            f"{ollama_host()}/api/pull",
            data=json.dumps({"model": model, "stream": True}).encode(),
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(request, timeout=3600) as response:
                for line in response:
                    self.wfile.write(line)
                    self.wfile.flush()
        except OSError as exc:
            self.wfile.write(json.dumps({"error": f"Ollama unreachable: {exc}"}).encode() + b"\n")

    def log_message(self, *args) -> None:
        pass


def serve_background(host: str = "127.0.0.1", port: int = 0) -> tuple[ThreadingHTTPServer, str]:
    """Start the local UI server in a daemon thread and return (httpd, url)."""
    httpd = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://{host}:{httpd.server_port}"


def serve(host: str = "127.0.0.1", port: int = 8765, open_browser: bool = True) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    url = f"http://{host}:{port}"
    print(f"AegisAI UI running at {url} (Ctrl+C to stop)")
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
