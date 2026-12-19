"""Live container telemetry: ports, priority, author, executor, CPU/RAM/Net-debit, and anomaly detection."""
from __future__ import annotations

import json
import re
import subprocess

from aegisai.collectors.docker_live import DockerUnavailable, parse_inspect_json
from aegisai.models import SEVERITY_ORDER
from aegisai.rules.compose_rules import run_all

_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?i?B)", re.I)
_UNITS = {
    "B": 1 / (1024 ** 2),
    "KB": 1e3 / (1024 ** 2),
    "KIB": 1 / 1024,
    "MB": 1e6 / (1024 ** 2),
    "MIB": 1.0,
    "GB": 1e9 / (1024 ** 2),
    "GIB": 1024.0,
    "TB": 1e12 / (1024 ** 2),
    "TIB": 1024.0 ** 2,
}


def parse_size_mb(raw: str) -> float:
    m = _SIZE_RE.search(raw or "")
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2).upper()
    return round(val * _UNITS.get(unit, 1.0), 3)


def parse_pct(raw: str) -> float:
    try:
        return round(float(str(raw).replace("%", "").strip()), 2)
    except ValueError:
        return 0.0


def parse_pair_mb(raw: str) -> tuple[float, float]:
    parts = str(raw or "").split("/")
    first = parse_size_mb(parts[0]) if len(parts) > 0 else 0.0
    second = parse_size_mb(parts[1]) if len(parts) > 1 else 0.0
    return first, second


def detect_anomalies(current: dict, history: list[dict]) -> list[str]:
    """Flag potential exploit / abuse indicators from live resources and recent history."""
    alerts: list[str] = []
    if current["cpu_pct"] >= 85.0:
        alerts.append(f"High CPU spike ({current['cpu_pct']}%)")
    if current["pids"] >= 200:
        alerts.append(f"High PID count ({current['pids']} processes)")
    if history:
        prev = history[0]
        net_delta = (current["net_rx_mb"] + current["net_tx_mb"]) - (prev["net_rx_mb"] + prev["net_tx_mb"])
        if net_delta >= 50.0:
            alerts.append(f"Sudden network debit surge (+{round(net_delta, 1)} MiB)")
        if prev["pids"] > 0 and current["pids"] >= prev["pids"] * 2 and current["pids"] - prev["pids"] >= 20:
            alerts.append(f"Process fork spike ({prev['pids']} -> {current['pids']} PIDs)")
    return alerts


def collect_telemetry() -> list[dict]:
    """Gather metadata + resource usage for all running Docker containers."""
    try:
        ps = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=10)
    except FileNotFoundError as exc:
        raise DockerUnavailable("Docker CLI not found on PATH.") from exc
    except subprocess.TimeoutExpired as exc:
        raise DockerUnavailable("Docker CLI timed out.") from exc

    if ps.returncode != 0:
        raise DockerUnavailable(ps.stderr.strip() or "Docker daemon is not running.")
    ids = [ln.strip() for ln in ps.stdout.splitlines() if ln.strip()]
    if not ids:
        return []

    insp = subprocess.run(["docker", "inspect", *ids], capture_output=True, text=True, timeout=15)
    if insp.returncode != 0:
        raise DockerUnavailable(insp.stderr.strip() or "docker inspect failed.")

    stats_proc = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{json .}}", *ids],
        capture_output=True,
        text=True,
        timeout=20,
    )
    stats_by_name: dict[str, dict] = {}
    if stats_proc.returncode == 0:
        for ln in stats_proc.stdout.splitlines():
            if not ln.strip():
                continue
            try:
                st = json.loads(ln)
                stats_by_name[str(st.get("Name", "")).lstrip("/")] = st
            except ValueError:
                continue

    raw_containers = json.loads(insp.stdout)
    asset = parse_inspect_json(insp.stdout)
    findings = run_all(asset)

    # Worst severity per container name
    worst_by_svc: dict[str, str] = {}
    for f in findings:
        cur = worst_by_svc.get(f.service)
        if cur is None or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[cur]:
            worst_by_svc[f.service] = f.severity.value

    out: list[dict] = []
    for c, svc in zip(raw_containers, asset.services):
        cfg = c.get("Config") or {}
        labels = cfg.get("Labels") or {}
        author = (
            labels.get("org.opencontainers.image.authors")
            or labels.get("maintainer")
            or labels.get("author")
            or "unknown"
        )
        executor = svc.user or "root (default)"
        st = stats_by_name.get(svc.name, {})
        mem_used, _ = parse_pair_mb(st.get("MemUsage", "0B / 0B"))
        net_rx, net_tx = parse_pair_mb(st.get("NetIO", "0B / 0B"))
        blk_r, blk_w = parse_pair_mb(st.get("BlockIO", "0B / 0B"))
        try:
            pids = int(st.get("PIDs") or 0)
        except ValueError:
            pids = 0

        out.append({
            "name": svc.name,
            "image": svc.image or "unknown",
            "ports": svc.ports,
            "priority": worst_by_svc.get(svc.name, "low"),
            "author": str(author),
            "executor": executor,
            "cpu_pct": parse_pct(st.get("CPUPerc", "0%")),
            "mem_mb": mem_used,
            "mem_pct": parse_pct(st.get("MemPerc", "0%")),
            "net_rx_mb": net_rx,
            "net_tx_mb": net_tx,
            "block_read_mb": blk_r,
            "block_write_mb": blk_w,
            "pids": pids,
        })
    return out
