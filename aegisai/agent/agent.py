"""Tool-using security agent (Ollama native tool calling).

Instead of answering in one shot, the model investigates: it calls tools to list
findings, inspect a service, read attack paths and VERIFY what the automatic fixes
achieve (a real re-scan), then writes its analysis. Every step is recorded in a trace.

Guardrails: tools are read-only, secret values never appear in tool results,
the loop is capped, unknown tools are reported instead of executed, and the final
answer goes through the same validation as before (invented finding ids dropped)."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

import yaml

from aegisai.agent.advisor import SYSTEM_PROMPT, AIUnavailable, ollama_host, parse_response, redact
from aegisai.autofix import harden
from aegisai.models import AIAnalysis, Asset, Finding
from aegisai.rules.analysis import find_chains, risk_score

MAX_STEPS = 6

AGENT_PROMPT = SYSTEM_PROMPT + """

You are an AGENT with tools. Work step by step:
1. Call list_findings first. Never answer before you have used at least this tool.
2. Call get_attack_paths, and get_service for the riskiest services.
3. Call verify_fix to measure what the automatic fixes achieve, and base your fix advice on it.
4. When you have enough evidence, reply with ONLY the JSON object."""

TOOLS = [
    {"type": "function", "function": {
        "name": "list_findings", "description": "List the scanner findings, optionally only one severity.",
        "parameters": {"type": "object", "properties": {"severity": {"type": "string", "enum": ["critical", "high", "medium", "low"]}}}}},
    {"type": "function", "function": {
        "name": "get_service", "description": "Get the security-relevant configuration of one service (no secret values).",
        "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {
        "name": "get_attack_paths", "description": "Get combinations of findings on one service that are worse together.",
        "parameters": {"type": "object", "properties": {}}}},
    {"type": "function", "function": {
        "name": "verify_fix", "description": "Apply the safe automatic fixes to a copy and re-scan it. Returns the measured score after.",
        "parameters": {"type": "object", "properties": {}}}},
]


class ToolsUnsupported(AIUnavailable):
    """The chosen model cannot call tools: the caller falls back to a single-shot analysis."""


def _run_tool(name: str, args: dict, asset: Asset, findings: list[Finding], text: str | None):
    if name == "list_findings":
        sev = str(args.get("severity") or "").lower()
        return [{"id": f.id, "title": f.title, "severity": f.severity.value, "service": f.service, "evidence": f.evidence}
                for f in findings if not sev or f.severity.value == sev]
    if name == "get_service":
        s = next((x for x in asset.services if x.name == args.get("name")), None)
        if not s:
            return {"error": "unknown service", "services": [x.name for x in asset.services]}
        return {"name": s.name, "image": s.image, "user": s.user, "privileged": s.privileged, "ports": s.ports,
                "volumes": s.volumes, "cap_add": s.cap_add, "network_mode": s.network_mode,
                "env_keys": sorted(s.environment)}  # keys only, never values
    if name == "get_attack_paths":
        return find_chains(findings)
    if name == "verify_fix":
        if not text:
            return {"error": "source file not available"}
        try:
            r = harden(text)
        except (ValueError, yaml.YAMLError):
            return {"error": "the source is not a Compose file, so fixes cannot be verified"}
        return {"applied": r["applied"], "score_before": risk_score(findings),
                "score_after": r["risk_after"], "findings_left": r["remaining"]}
    return {"error": f"unknown tool '{name}'"}


def _summary(name: str, result) -> str:
    if isinstance(result, dict) and "error" in result:
        return "error: " + result["error"]
    if name == "list_findings":
        return f"{len(result)} findings"
    if name == "get_attack_paths":
        return f"{len(result)} attack paths"
    if name == "verify_fix":
        return f"score {result['score_before']['score']} to {result['score_after']['score']} after {len(result['applied'])} fixes"
    return f"read service {result.get('name')}"


def _ollama_message(model: str, messages: list[dict], use_tools: bool = True) -> dict:
    payload = {"model": model, "messages": [{"role": "system", "content": AGENT_PROMPT}, *messages],
               "stream": False, "options": {"temperature": 0}}
    if use_tools:
        payload["tools"] = TOOLS
    else:
        payload["format"] = "json"
    request = urllib.request.Request(f"{ollama_host()}/api/chat", data=json.dumps(payload).encode("utf-8"),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=float(os.environ.get("AEGISAI_TIMEOUT", "300"))) as r:
            return json.loads(r.read().decode("utf-8"))["message"]
    except urllib.error.HTTPError as exc:  # must come before URLError
        body = exc.read().decode("utf-8", "ignore").lower()
        if exc.code == 404:
            raise AIUnavailable(f"model '{model}' is not installed. Run: ollama pull {model}") from exc
        if exc.code == 400 and "tool" in body:
            raise ToolsUnsupported(f"model '{model}' does not support tools") from exc
        raise AIUnavailable(f"Ollama returned HTTP {exc.code}") from exc
    except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
        raise AIUnavailable(
            f"cannot reach Ollama at {ollama_host()}. Install it from https://ollama.com and make sure it is running"
        ) from exc


def run_agent(asset: Asset, findings: list[Finding], model: str, source_text: str | None = None) -> AIAnalysis:
    messages = [{"role": "user", "content":
                 f"Audit this infrastructure: {len(asset.services)} services, {len(findings)} findings. Use your tools."}]
    trace: list[dict] = []
    final = None
    for _ in range(MAX_STEPS):
        message = _ollama_message(model, messages)
        calls = message.get("tool_calls") or []
        if not calls:
            final = message.get("content") or ""
            break
        messages.append(message)
        for call in calls:
            fn = call.get("function") or {}
            name, args = str(fn.get("name", "")), fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {}
            result = _run_tool(name, args if isinstance(args, dict) else {}, asset, findings, source_text)
            trace.append({"step": len(trace) + 1, "tool": name, "args": args, "summary": _summary(name, result)})
            messages.append({"role": "tool", "tool_name": name, "content": redact(json.dumps(result))})
    if final is None:  # step cap reached: force a final answer
        messages.append({"role": "user", "content": "Stop using tools now. Reply with ONLY the JSON object."})
        final = _ollama_message(model, messages, use_tools=False).get("content") or ""
    try:
        analysis = parse_response(final, findings)
    except ValueError:
        messages += [{"role": "assistant", "content": final},
                     {"role": "user", "content": "That was not valid. Reply with ONLY the JSON object in the exact shape required."}]
        analysis = parse_response(_ollama_message(model, messages, use_tools=False).get("content") or "", findings)
    analysis.trace = trace
    return analysis
