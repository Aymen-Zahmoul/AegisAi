"""Collector: reads a Docker Compose file into an Asset (read-only)."""
from __future__ import annotations

from pathlib import Path

import yaml

from aegisai.models import Asset, Service


def _as_list(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, list) else [value]


def _port(p) -> str:
    # Long syntax: {target: 80, published: 8080, host_ip: 127.0.0.1}
    if isinstance(p, dict):
        parts = [str(x) for x in (p.get("host_ip"), p.get("published"), p.get("target")) if x not in (None, "")]
        return ":".join(parts)
    return str(p)


def _volume(v) -> str:
    if isinstance(v, dict):
        return f"{v.get('source', '')}:{v.get('target', '')}"
    return str(v)


def _env(e) -> dict[str, str]:
    if isinstance(e, dict):
        return {str(k): "" if val is None else str(val) for k, val in e.items()}
    out: dict[str, str] = {}
    for item in _as_list(e):
        key, _, val = str(item).partition("=")
        out[key] = val
    return out


def collect_compose(path: str | Path) -> Asset:
    """Parse a Compose file. Note: quote port mappings ("8080:80"), because
    YAML 1.1 can read unquoted values like 22:22 as base-60 integers."""
    p = Path(path)
    data = yaml.safe_load(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        raise ValueError(f"{p}: no 'services' section found, this is not a Compose file")

    services = []
    for name, cfg in data["services"].items():
        cfg = cfg or {}
        services.append(
            Service(
                name=str(name),
                image=cfg.get("image"),
                has_build="build" in cfg,
                user=None if cfg.get("user") is None else str(cfg["user"]),
                privileged=bool(cfg.get("privileged", False)),
                ports=[_port(x) for x in _as_list(cfg.get("ports"))],
                volumes=[_volume(x) for x in _as_list(cfg.get("volumes"))],
                cap_add=[str(x).upper() for x in _as_list(cfg.get("cap_add"))],
                network_mode=cfg.get("network_mode"),
                environment=_env(cfg.get("environment")),
                read_only=bool(cfg.get("read_only", False)),
                pid=cfg.get("pid"),
                ipc=cfg.get("ipc"),
                userns_mode=cfg.get("userns_mode"),
                cgroup=cfg.get("cgroup"),
                devices=[str(x) for x in _as_list(cfg.get("devices"))],
                security_opt=[str(x) for x in _as_list(cfg.get("security_opt"))],
            )
        )
    return Asset(source=str(p), services=services)
