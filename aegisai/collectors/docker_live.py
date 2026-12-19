"""Live Docker collector: inspects running containers via Docker CLI (read-only)."""
from __future__ import annotations

import json
import subprocess

from aegisai.models import Asset, Service


class DockerUnavailable(RuntimeError):
    """Raised when Docker CLI is missing or the daemon is not running."""


def parse_inspect_json(raw_json: str) -> Asset:
    """Convert `docker inspect` JSON output into an AegisAI Asset."""
    containers = json.loads(raw_json)
    services: list[Service] = []
    for c in containers:
        cfg = c.get("Config") or {}
        host = c.get("HostConfig") or {}
        name = str(c.get("Name") or c.get("Id", "container")[:12]).lstrip("/")

        # Ports
        ports: list[str] = []
        for cport, bindings in (host.get("PortBindings") or {}).items():
            target = str(cport).split("/")[0]
            if bindings:
                for b in bindings:
                    hip = b.get("HostIp") or ""
                    hp = b.get("HostPort") or target
                    ports.append(f"{hip}:{hp}:{target}" if hip else f"{hp}:{target}")

        # Mounts
        volumes = [
            f"{m.get('Source', '')}:{m.get('Destination', '')}" + ("" if m.get("RW", True) else ":ro")
            for m in (c.get("Mounts") or [])
        ]

        # Env
        env: dict[str, str] = {}
        for item in cfg.get("Env") or []:
            k, _, v = str(item).partition("=")
            env[k] = v

        # Devices
        devices = [
            f"{d.get('PathOnHost', '')}:{d.get('PathInContainer', '')}"
            for d in (host.get("Devices") or [])
        ]

        readonly = bool(host.get("ReadonlyRootfs", False))
        net_mode = host.get("NetworkMode")
        pid_mode = host.get("PidMode") or None
        ipc_mode = host.get("IpcMode") or None
        userns = host.get("UsernsMode") or None
        cgroup = host.get("CgroupnsMode") or None

        services.append(
            Service(
                name=name,
                image=cfg.get("Image"),
                user=cfg.get("User") or None,
                privileged=bool(host.get("Privileged", False)),
                ports=ports,
                volumes=volumes,
                cap_add=[str(x).upper() for x in (host.get("CapAdd") or [])],
                network_mode=net_mode if net_mode != "default" else None,
                environment=env,
                read_only=readonly,
                security_opt=[str(x) for x in (host.get("SecurityOpt") or [])],
                pid=pid_mode if pid_mode == "host" else None,
                ipc=ipc_mode if ipc_mode == "host" else None,
                userns_mode=userns if userns == "host" else None,
                cgroup=cgroup if cgroup == "host" else None,
                devices=devices,
            )
        )
    return Asset(source="running Docker containers", services=services)


def collect_live_docker() -> Asset:
    """Inspect all currently running Docker containers (read-only)."""
    try:
        ps = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=10)
    except FileNotFoundError as exc:
        raise DockerUnavailable("Docker CLI not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise DockerUnavailable("Docker CLI timed out.") from exc

    if ps.returncode != 0:
        msg = ps.stderr.strip() or "Docker daemon is not running."
        raise DockerUnavailable(msg)

    ids = [line.strip() for line in ps.stdout.splitlines() if line.strip()]
    if not ids:
        return Asset(source="running Docker containers", services=[])

    insp = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=15)
    if insp.returncode != 0:
        raise DockerUnavailable(insp.stderr.strip() or "docker inspect failed.")
    return parse_inspect_json(insp.stdout)
