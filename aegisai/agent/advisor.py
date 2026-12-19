"""The AI step: turns rule-engine findings into a prioritized, contextual analysis.

Default provider: Ollama (free, runs a local model, nothing leaves the machine).
Optional provider: Anthropic API.

Guardrails: the model only sees structured findings, secrets are redacted,
environment values are never sent, its output is validated, and any finding
id it invents is dropped."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import urllib.error
import urllib.request

from aegisai.agent.rag import retrieve_context
from aegisai.history import get_cached_ai, set_cached_ai
from aegisai.models import AIAnalysis, Asset, Finding

DEFAULT_PROVIDER = "ollama"
DEFAULT_MODELS = {"ollama": "qwen2.5:7b", "anthropic": "claude-sonnet-5-5"}
DEFAULT_OLLAMA_HOST = "http://localhost:11434"

SYSTEM_PROMPT = """You are AegisAI, a security analyst reviewing container infrastructure.
You receive structured findings produced by deterministic scanners. Rules:
- Use ONLY the findings and service context provided. Never invent findings, services, ports or CVEs.
- Cite finding ids exactly as given.
- Correlate findings across and within services (for example root + Docker socket = path to host takeover) and rate the combined risk.
- Give concrete, minimal fixes (Compose snippets), not generic advice. Keep "why" and "fix" under 60 words each.
- Write in English.
- Respond with a single JSON object and nothing else, in exactly this shape:
{"summary": "...", "priorities": [{"finding_ids": ["AEG-003:web"], "risk": "critical", "why": "...", "fix": "..."}]}
"risk" must be one of: critical, high, medium, low. Order priorities from most to least urgent."""

_SECRET_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:password|passwd|secret|token|api_?key|private_?key)[A-Z0-9_]*)\s*([=:])\s*\S+"
)


class AIUnavailable(RuntimeError):
    """Raised when the AI step cannot run (Ollama down, model missing, no key...)."""


def redact(text: str) -> str:
    return _SECRET_RE.sub(r"\1\2[REDACTED]", text)


def build_payload(asset: Asset, findings: list[Finding]) -> str:
    services = [
        {
            "name": s.name, "image": s.image, "user": s.user, "privileged": s.privileged,
            "ports": s.ports, "volumes": s.volumes, "cap_add": s.cap_add,
            "network_mode": s.network_mode, "env_keys": sorted(s.environment),  # keys only, never values
        }
        for s in asset.services
    ]
    items = [
        {"id": f.id, "title": f.title, "severity": f.severity.value, "service": f.service,
         "evidence": f.evidence, "reference": f.standard_ref}
        for f in findings
    ]
    rag_refs = retrieve_context(findings, limit=4)
    payload = {"services": services, "findings": items}
    if rag_refs:
        payload["security_references"] = rag_refs
    return redact(json.dumps(payload, indent=2))


def _normalize(raw: object) -> dict:
    """Small local models are sloppy: fix casing and types before validating."""
    if not isinstance(raw, dict):
        raise ValueError("model output is not a JSON object")
    priorities = []
    for p in raw.get("priorities") or []:
        if not isinstance(p, dict):
            continue
        ids = p.get("finding_ids", [])
        if isinstance(ids, str):
            ids = [ids]
        priorities.append({
            "finding_ids": [str(i).strip() for i in ids],
            "risk": str(p.get("risk", "")).strip().lower(),
            "why": str(p.get("why", "")),
            "fix": str(p.get("fix", "")),
        })
    return {"summary": str(raw.get("summary", "")), "priorities": priorities}


def parse_response(text: str, findings: list[Finding]) -> AIAnalysis:
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("model did not return a JSON object")
    analysis = AIAnalysis.model_validate(_normalize(json.loads(text[start : end + 1])))
    valid = {f.id for f in findings}
    kept = []
    for p in analysis.priorities:
        p.finding_ids = [i for i in p.finding_ids if i in valid]  # drop invented ids
        if p.finding_ids:
            kept.append(p)
    analysis.priorities = kept
    return analysis


def ollama_host() -> str:
    host = os.environ.get("OLLAMA_HOST", DEFAULT_OLLAMA_HOST).rstrip("/")
    return host if host.startswith("http") else "http://" + host


def list_ollama_models() -> dict:
    """Which models are installed locally? Never raises: the UI uses it to guide setup."""
    try:
        with urllib.request.urlopen(f"{ollama_host()}/api/tags", timeout=3) as response:
            data = json.loads(response.read().decode("utf-8"))
        return {"running": True, "models": sorted(m["name"] for m in data.get("models", []))}
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        return {"running": False, "models": []}


def _chat_ollama(model: str, system: str, messages: list[dict]) -> str:
    host = os.environ.get("OLLAMA_HOST", DEFAULT_OLLAMA_HOST).rstrip("/")
    if not host.startswith("http"):
        host = "http://" + host
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": system}, *messages],
        "stream": False,
        "format": "json",  # constrains the output to valid JSON
        "options": {"temperature": 0},
    }).encode("utf-8")
    request = urllib.request.Request(
        f"{host}/api/chat", data=body, headers={"Content-Type": "application/json"}
    )
    timeout = float(os.environ.get("AEGISAI_TIMEOUT", "300"))
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:  # must come before URLError
        if exc.code == 404:
            raise AIUnavailable(f"model '{model}' is not installed. Run: ollama pull {model}") from exc
        raise AIUnavailable(f"Ollama returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise AIUnavailable(
            f"cannot reach Ollama at {host}. Install it from https://ollama.com and make sure it is running"
        ) from exc
    return data["message"]["content"]


def _chat_anthropic(model: str, system: str, messages: list[dict]) -> str:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        raise AIUnavailable("ANTHROPIC_API_KEY is not set")
    try:
        import anthropic
    except ImportError as exc:
        raise AIUnavailable("the 'anthropic' package is not installed (pip install -e .[ai])") from exc
    message = anthropic.Anthropic().messages.create(
        model=model, max_tokens=2000, system=system, messages=messages
    )
    return "".join(b.text for b in message.content if getattr(b, "type", "") == "text")


def analyze(
    asset: Asset, findings: list[Finding], provider: str | None = None, model: str | None = None,
    source_text: str | None = None, agent: bool = True,
) -> AIAnalysis | None:
    if not findings:
        return None
    provider = (provider or os.environ.get("AEGISAI_PROVIDER", DEFAULT_PROVIDER)).lower()
    if provider not in DEFAULT_MODELS:
        raise AIUnavailable(f"unknown provider '{provider}' (use: {', '.join(DEFAULT_MODELS)})")
    model = model or os.environ.get("AEGISAI_MODEL") or DEFAULT_MODELS[provider]
    payload_str = build_payload(asset, findings)
    cache_key = hashlib.sha256(f"{provider}:{model}:{payload_str}".encode("utf-8")).hexdigest()
    use_cache = os.environ.get("AEGISAI_CACHE", "1") != "0"
    if use_cache:
        try:
            cached = get_cached_ai(cache_key)
            if cached:
                return AIAnalysis.model_validate_json(cached)
        except (OSError, sqlite3.Error, ValueError):
            pass

    chat = _chat_ollama if provider == "ollama" else _chat_anthropic
    if provider == "ollama" and agent and os.environ.get("AEGISAI_AGENT", "1") != "0":
        from aegisai.agent.agent import ToolsUnsupported, run_agent

        try:
            result = run_agent(asset, findings, model, source_text)
            if result and use_cache:
                try:
                    set_cached_ai(cache_key, result.model_dump_json())
                except (OSError, sqlite3.Error):
                    pass
            return result
        except ToolsUnsupported:
            pass  # this model cannot call tools: fall back to the single-shot analysis below

    messages = [{"role": "user", "content": payload_str}]
    text = chat(model, SYSTEM_PROMPT, messages)
    try:
        result = parse_response(text, findings)
    except ValueError:
        # One retry: local models sometimes break the format. Show the bad reply and insist.
        messages += [
            {"role": "assistant", "content": text},
            {"role": "user", "content": "That was not valid. Reply with ONLY the JSON object in the exact shape required."},
        ]
        result = parse_response(chat(model, SYSTEM_PROMPT, messages), findings)
    if result and use_cache:
        try:
            set_cached_ai(cache_key, result.model_dump_json())
        except (OSError, sqlite3.Error):
            pass
    return result
