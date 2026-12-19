"""Collector: reads Kubernetes YAML manifests (Pod, Deployment, StatefulSet, DaemonSet, Job) into an Asset."""
from __future__ import annotations

from pathlib import Path

import yaml

from aegisai.models import Asset, Service

K8S_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}


def is_k8s_text(text: str) -> bool:
    """Return True if text appears to be a Kubernetes YAML manifest."""
    try:
        for doc in yaml.safe_load_all(text):
            if isinstance(doc, dict) and doc.get("apiVersion") and doc.get("kind") in K8S_KINDS:
                return True
    except yaml.YAMLError:
        return False
    return False


def _pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template", {}).get("spec")
    return (spec.get("template") or {}).get("spec")


def parse_k8s_text(text: str, source: str = "k8s-manifest.yml") -> Asset:
    """Parse one or more Kubernetes manifests into an AegisAI Asset."""
    services: list[Service] = []
    for doc in yaml.safe_load_all(text):
        if not isinstance(doc, dict) or doc.get("kind") not in K8S_KINDS:
            continue
        meta_name = str((doc.get("metadata") or {}).get("name") or doc.get("kind", "workload"))
        pspec = _pod_spec(doc)
        if not isinstance(pspec, dict):
            continue

        pod_sec = pspec.get("securityContext") or {}
        pod_uid = pod_sec.get("runAsUser")
        pod_non_root = pod_sec.get("runAsNonRoot")
        host_net = "host" if pspec.get("hostNetwork") else None
        host_pid = "host" if pspec.get("hostPID") else None
        host_ipc = "host" if pspec.get("hostIPC") else None

        vol_paths: dict[str, str] = {}
        for v in pspec.get("volumes") or []:
            if isinstance(v, dict) and isinstance(v.get("hostPath"), dict):
                hp = str(v["hostPath"].get("path") or "")
                if hp and v.get("name"):
                    vol_paths[str(v["name"])] = hp

        containers = [*(pspec.get("containers") or []), *(pspec.get("initContainers") or [])]
        for c in containers:
            if not isinstance(c, dict):
                continue
            cname = f"{meta_name}/{c.get('name', 'container')}"
            sc = c.get("securityContext") or {}
            uid = sc.get("runAsUser", pod_uid)
            non_root = sc.get("runAsNonRoot", pod_non_root)
            user_str = str(uid) if uid is not None else ("1000" if non_root is True else None)

            caps = ((sc.get("capabilities") or {}).get("add")) or []
            sec_opt = []
            if sc.get("allowPrivilegeEscalation") is True:
                sec_opt.append("allowPrivilegeEscalation:true")

            ports = []
            for p in c.get("ports") or []:
                if isinstance(p, dict) and p.get("containerPort") is not None:
                    hp = p.get("hostPort")
                    cp = p["containerPort"]
                    if hp:
                        ports.append(f"{hp}:{cp}")

            volumes = []
            for vm in c.get("volumeMounts") or []:
                if isinstance(vm, dict) and vm.get("name") in vol_paths:
                    ro = ":ro" if vm.get("readOnly") else ""
                    volumes.append(f"{vol_paths[vm['name']]}:{vm.get('mountPath', '')}{ro}")

            env: dict[str, str] = {}
            for e in c.get("env") or []:
                if isinstance(e, dict) and e.get("name") and "value" in e and e["value"] is not None:
                    env[str(e["name"])] = str(e["value"])

            services.append(
                Service(
                    name=cname,
                    image=c.get("image"),
                    user=user_str,
                    privileged=bool(sc.get("privileged", False)),
                    ports=ports,
                    volumes=volumes,
                    cap_add=[str(x).upper() for x in caps],
                    network_mode=host_net,
                    environment=env,
                    read_only=bool(sc.get("readOnlyRootFilesystem", False)),
                    security_opt=sec_opt,
                    pid=host_pid,
                    ipc=host_ipc,
                )
            )

    if not services:
        raise ValueError(f"{source}: no Kubernetes containers found")
    return Asset(source=source, services=services)


def collect_k8s(path: str | Path) -> Asset:
    p = Path(path)
    return parse_k8s_text(p.read_text(encoding="utf-8"), source=str(p))
