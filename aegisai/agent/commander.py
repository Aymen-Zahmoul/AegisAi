"""Natural-language (English / French) container & Compose command planner using local Ollama."""
from __future__ import annotations

import json
import os

import yaml

from aegisai.agent.advisor import DEFAULT_MODELS, _chat_ollama, redact

CHAT_PROMPT = """You are AegisAI, a helpful local container security assistant.
You understand English, French, and Tunisian Arabic (Derja — Arabic script and Latin/Arabizi).
Respond with a single JSON object in this exact shape:
{"reply": "...", "compose_yaml": "..."}
Rules:
- Keep "reply" clear, concise, and practical, in the same language as the user's message.
- If the user asks to create or modify a Docker Compose / Kubernetes config, include valid YAML in "compose_yaml"; otherwise set "compose_yaml" to "".
- Never invent CVEs or fake findings. Follow least-privilege defaults (non-root user, loopback DB ports, pinned tags)."""

COMMAND_PROMPT = """You are AegisAI's container assistant. You understand English, French, and Tunisian Arabic (Derja — both Arabic script and Latin/Arabizi like "aamel", "zid", "baddel", "khaddem", "sakker").
Given the user's command and the current Docker Compose YAML (which may be empty), produce a safe, minimal action plan.
Rules:
- Reply ONLY with a single JSON object in this exact shape:
  {"action": "create_compose|edit_compose|run_sandbox|explain", "summary": "...", "compose_yaml": "..."}
- If the user asks to create a container/service, edit settings, add/change ports/volumes/users/limits, output the complete updated valid Docker Compose YAML in "compose_yaml".
- Follow security best practices by default (non-root user when appropriate, loopback ports for databases, pinned tags, no privileged: true).
- If the user asks to run/start/test containers, set "action": "run_sandbox" and include the YAML to run.
- Write "summary" in the same language/style as the user's command (English, French, or Tunisian Arabic)."""


def plan_command(prompt: str, compose_yaml: str = "", model: str | None = None, lang: str = "en") -> dict:
    """Translate an English/French voice or text prompt into a validated Compose/sandbox action plan."""
    if not prompt.strip():
        raise ValueError("Command prompt cannot be empty.")
    chosen_model = model or os.environ.get("AEGISAI_MODEL") or DEFAULT_MODELS["ollama"]
    user_msg = json.dumps({
        "language_hint": lang,
        "command": prompt.strip(),
        "current_compose": compose_yaml.strip() or "(empty)",
    })
    raw_reply = _chat_ollama(chosen_model, COMMAND_PROMPT, [{"role": "user", "content": user_msg}])
    start, end = raw_reply.find("{"), raw_reply.rfind("}")
    if start == -1 or end <= start:
        raise ValueError("Model did not return a valid JSON action plan.")
    plan = json.loads(raw_reply[start : end + 1])
    action = str(plan.get("action", "explain")).strip().lower()
    if action not in {"create_compose", "edit_compose", "run_sandbox", "explain"}:
        action = "explain"
    new_yaml = str(plan.get("compose_yaml") or "").strip()
    if new_yaml:
        parsed = yaml.safe_load(new_yaml)
        if not isinstance(parsed, dict) or not isinstance(parsed.get("services"), dict):
            raise ValueError("Generated YAML is missing a valid 'services:' section.")
    return {
        "action": action,
        "summary": str(plan.get("summary") or "Action ready."),
        "compose_yaml": new_yaml,
    }


def chat_reply(
    messages: list[dict],
    compose_yaml: str = "",
    model: str | None = None,
    lang: str = "en",
) -> dict:
    """Run a multi-turn conversational security chat with optional Compose context."""
    chosen_model = model or os.environ.get("AEGISAI_MODEL") or DEFAULT_MODELS["ollama"]
    clean_msgs = [
        {"role": "assistant" if m.get("role") == "assistant" else "user", "content": redact(str(m.get("content") or ""))}
        for m in messages[-12:]
        if str(m.get("content") or "").strip()
    ]
    if not clean_msgs:
        raise ValueError("Message cannot be empty.")
    if compose_yaml.strip():
        clean_msgs[-1]["content"] += f"\n\n[Language hint: {lang}]\n[Current YAML context (redacted)]:\n{redact(compose_yaml[:4000])}"
    else:
        clean_msgs[-1]["content"] += f"\n\n[Language hint: {lang}]"

    raw = _chat_ollama(chosen_model, CHAT_PROMPT, clean_msgs)
    start, end = raw.find("{"), raw.rfind("}")
    if start == -1 or end <= start:
        return {"reply": raw.strip(), "compose_yaml": ""}
    data = json.loads(raw[start : end + 1])
    new_yaml = str(data.get("compose_yaml") or "").strip()
    if new_yaml:
        try:
            yaml.safe_load(new_yaml)
        except yaml.YAMLError:
            new_yaml = ""
    return {
        "reply": str(data.get("reply") or raw.strip()),
        "compose_yaml": new_yaml,
    }
