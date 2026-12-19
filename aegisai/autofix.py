"""Auto-fix: builds a hardened copy of a Compose file. The original is never touched.

Only changes that remove a clear risk are applied. Changes that depend on the
application (non-root user, secrets, image versions, public web ports) are left
to the human and counted in "remaining". After fixing, the rules run again on
the result, so the score shown is measured, not promised."""
from __future__ import annotations

import copy
import difflib
import tempfile
from pathlib import Path

import yaml

from aegisai.collectors.compose import _port, collect_compose
from aegisai.rules.analysis import risk_score
from aegisai.rules.compose_rules import (
    DANGEROUS_CAPS, SECRET_KEY, SENSITIVE_MOUNTS, SENSITIVE_PORTS, _is_exposed, run_all,
)


def _dump(data: dict) -> str:
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)


def _masked(data: dict) -> dict:
    """Copy with secret values hidden, used only for the diff shown on screen."""
    out = copy.deepcopy(data)
    for cfg in out["services"].values():
        env = cfg.get("environment") if isinstance(cfg, dict) else None
        if isinstance(env, dict):
            for k, v in env.items():
                if SECRET_KEY.search(str(k)) and v and not str(v).startswith("$"):
                    env[k] = "***"
        elif isinstance(env, list):
            for i, item in enumerate(env):
                key, sep, val = str(item).partition("=")
                if sep and SECRET_KEY.search(key) and val and not val.startswith("$"):
                    env[i] = f"{key}=***"
    return out


def _source(volume) -> str:
    return str(volume.get("source") or "") if isinstance(volume, dict) else str(volume).split(":")[0]


def _fix_ports(name: str, ports: list, applied: list[str]) -> list:
    out = []
    for p in ports:
        text = _port(p)
        parts = text.split("/")[0].split(":")
        if _is_exposed(text) and any(x in SENSITIVE_PORTS for x in parts):
            if isinstance(p, dict):
                p = {**p, "host_ip": "127.0.0.1"}
            elif len(parts) == 2:
                p = "127.0.0.1:" + str(p)
            else:
                out.append(p)  # bare "5432": left for the human
                continue
            applied.append(f"{name}: bound port {text} to 127.0.0.1")
        out.append(p)
    return out


def harden(text: str) -> dict:
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        raise ValueError("no 'services' section found, this is not a Compose file")
    fixed, applied = copy.deepcopy(data), []

    for name, cfg in fixed["services"].items():
        if not isinstance(cfg, dict):
            continue
        if cfg.get("privileged"):
            del cfg["privileged"]
            applied.append(f"{name}: removed privileged: true")
        if cfg.get("network_mode") == "host":
            del cfg["network_mode"]
            applied.append(f"{name}: removed network_mode: host")
        for key in ("pid", "ipc"):
            if cfg.get(key) == "host":
                del cfg[key]
                applied.append(f"{name}: removed {key}: host")

        volumes = cfg.get("volumes") or []
        keep = [v for v in volumes if "docker.sock" not in _source(v)
                and (_source(v).rstrip("/") or "/") not in SENSITIVE_MOUNTS]
        for v in volumes:
            if v not in keep:
                applied.append(f"{name}: removed mount {v if isinstance(v, str) else _source(v)}")
        if len(keep) != len(volumes):
            cfg["volumes"] = keep
            if not keep:
                del cfg["volumes"]

        caps = [str(c) for c in cfg.get("cap_add") or []]
        good = [c for c in caps if c.upper() not in DANGEROUS_CAPS]
        if len(good) != len(caps):
            applied.append(f"{name}: removed capabilities " + ", ".join(c for c in caps if c not in good))
            cfg["cap_add"] = good
            if not good:
                del cfg["cap_add"]

        opts = [str(o) for o in cfg.get("security_opt") or []]
        good = [o for o in opts if o.replace("=", ":").lower() not in {"seccomp:unconfined", "apparmor:unconfined"}]
        if len(good) != len(opts):
            applied.append(f"{name}: removed unconfined security_opt")
            cfg["security_opt"] = good
            if not good:
                del cfg["security_opt"]

        if cfg.get("ports"):
            cfg["ports"] = _fix_ports(name, cfg["ports"], applied)

    before, after = _dump(_masked(data)), _dump(_masked(fixed))  # same formatter on both, so the diff is clean
    diff = "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), "original", "hardened"))
    after = _dump(fixed)  # the downloadable copy keeps your real values: it must still run your app
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "compose.yml"
        path.write_text(after, encoding="utf-8")
        remaining = run_all(collect_compose(path))
    return {
        "yaml": after,
        "diff": diff,
        "applied": applied,
        "remaining": len(remaining),
        "risk_after": risk_score(remaining),
    }
