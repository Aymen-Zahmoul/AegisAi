"""Collector: reads a Dockerfile into an Asset + structured instructions (read-only)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from aegisai.models import Asset, Service

_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.I)


@dataclass
class DockerfileInstruction:
    line: int
    op: str
    args: str


@dataclass
class DockerfileData:
    source: str
    instructions: list[DockerfileInstruction] = field(default_factory=list)
    stages: list[dict] = field(default_factory=list)


def is_dockerfile_text(text: str) -> bool:
    """Return True if text looks like a Dockerfile (first non-comment/empty line starts with FROM or ARG)."""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        return bool(re.match(r"^(FROM|ARG)\b", line, re.I))
    return False


def parse_dockerfile_text(text: str, source: str = "Dockerfile") -> tuple[Asset, DockerfileData]:
    """Parse Dockerfile text into an AegisAI Asset and DockerfileData."""
    instructions: list[DockerfileInstruction] = []
    buf = ""
    start_line = 1

    for idx, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = idx
        if stripped.startswith("#") and buf:
            continue
        if stripped.endswith("\\"):
            buf += stripped[:-1].rstrip() + " "
            continue
        full = (buf + stripped).strip()
        buf = ""
        if not full:
            continue
        parts = full.split(None, 1)
        op = parts[0].upper()
        args = parts[1] if len(parts) > 1 else ""
        instructions.append(DockerfileInstruction(line=start_line, op=op, args=args))

    if buf.strip():
        parts = buf.strip().split(None, 1)
        instructions.append(DockerfileInstruction(line=start_line, op=parts[0].upper(), args=parts[1] if len(parts) > 1 else ""))

    if not any(i.op == "FROM" for i in instructions):
        raise ValueError(f"{source}: no FROM instruction found, this is not a Dockerfile")

    stages: list[dict] = []
    current: dict | None = None
    for ins in instructions:
        if ins.op == "FROM":
            m = _FROM_RE.match(f"FROM {ins.args}")
            image = m.group(1) if m else ins.args.split()[0]
            alias = m.group(2) if m and m.group(2) else f"stage-{len(stages) + 1}"
            current = {"name": alias, "image": image, "user": None, "env": {}, "instructions": []}
            stages.append(current)
        elif current is not None:
            current["instructions"].append(ins)
            if ins.op == "USER":
                current["user"] = ins.args.strip()
            elif ins.op in {"ENV", "ARG"}:
                key, sep, val = ins.args.partition("=")
                if not sep and " " in ins.args:
                    key, _, val = ins.args.partition(" ")
                current["env"][key.strip()] = val.strip().strip('"\'')

    services = [
        Service(
            name=st["name"],
            image=st["image"],
            user=st["user"],
            environment=st["env"],
        )
        for st in stages
    ]
    return Asset(source=source, services=services), DockerfileData(source=source, instructions=instructions, stages=stages)


def collect_dockerfile(path: str | Path) -> tuple[Asset, DockerfileData]:
    p = Path(path)
    return parse_dockerfile_text(p.read_text(encoding="utf-8"), source=str(p))
