"""Rule engine: deterministic checks on Compose services.

Every finding carries evidence. The LLM never decides what is vulnerable;
it only interprets what these rules found. References use control titles
(numbering differs between CIS Docker Benchmark versions)."""
from __future__ import annotations

import re
from collections.abc import Callable

from aegisai.models import SEVERITY_ORDER, Asset, Finding, Service, Severity

LOOPBACK = {"127.0.0.1", "localhost", "::1", "[::1]"}
SENSITIVE_PORTS = {"1433", "3306", "5432", "6379", "9200", "11211", "27017"}
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "NET_ADMIN", "DAC_READ_SEARCH"}
SECRET_KEY = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)", re.I)
CIS = "CIS Docker Benchmark: "


def _finding(rule_id, svc, title, severity, evidence, ref, remediation) -> Finding:
    return Finding(
        id=f"{rule_id}:{svc.name}",
        rule_id=rule_id,
        title=title,
        severity=severity,
        service=svc.name,
        evidence=evidence,
        standard_ref=ref,
        remediation=remediation,
    )


def rule_root_user(svc: Service) -> list[Finding]:
    if svc.user is None or svc.user.split(":")[0] in {"root", "0"}:
        shown = "no 'user' set in the Compose file" if svc.user is None else f"user: {svc.user}"
        return [_finding(
            "AEG-001", svc, "Container may run as root", Severity.MEDIUM,
            f"{shown} (the image default may also be root)",
            CIS + "Ensure that a user for the container has been created",
            'Set a non-root user, for example: user: "1000:1000", and make sure the app works without root.',
        )]
    return []


def rule_privileged(svc: Service) -> list[Finding]:
    if svc.privileged:
        return [_finding(
            "AEG-002", svc, "Privileged container", Severity.CRITICAL,
            "privileged: true",
            CIS + "Ensure that privileged containers are not used",
            "Remove 'privileged: true'. Grant only the specific capability or device the service needs.",
        )]
    return []


def rule_docker_socket(svc: Service) -> list[Finding]:
    hits = [v for v in svc.volumes if "docker.sock" in v.split(":")[0]]
    if hits:
        return [_finding(
            "AEG-003", svc, "Docker socket mounted inside the container", Severity.HIGH,
            f"volume: {hits[0]}",
            CIS + "Ensure that the Docker socket is not mounted inside any containers",
            "Remove the docker.sock mount. If the service must talk to Docker, use a restricted socket proxy.",
        )]
    return []


def _is_exposed(port: str) -> bool:
    parts = port.split("/")[0].split(":")
    if len(parts) >= 3:  # ip:host:container
        return parts[0] not in LOOPBACK
    return True  # "8080:80" or "80" publish on all interfaces


def rule_exposed_ports(svc: Service) -> list[Finding]:
    exposed = [p for p in svc.ports if _is_exposed(p)]
    if not exposed:
        return []
    sensitive = any(
        part in SENSITIVE_PORTS for p in exposed for part in p.split("/")[0].split(":")
    )
    return [_finding(
        "AEG-004", svc,
        "Sensitive service published on all interfaces" if sensitive else "Port published on all interfaces",
        Severity.HIGH if sensitive else Severity.MEDIUM,
        "ports: " + ", ".join(exposed) + " (no loopback binding)",
        CIS + "Ensure that incoming container traffic is bound to a specific host interface",
        'Bind to loopback, for example "127.0.0.1:5432:5432", or drop the publish and use an internal network.',
    )]


def rule_capabilities(svc: Service) -> list[Finding]:
    bad = [c for c in svc.cap_add if c in DANGEROUS_CAPS]
    if bad:
        return [_finding(
            "AEG-005", svc, "Dangerous Linux capabilities added", Severity.HIGH,
            "cap_add: " + ", ".join(bad),
            CIS + "Ensure that Linux kernel capabilities are restricted within containers",
            "Drop the capability. Use cap_drop: [ALL] and add back only what is strictly required.",
        )]
    return []


def rule_plaintext_secrets(svc: Service) -> list[Finding]:
    keys = [
        k for k, v in svc.environment.items()
        if SECRET_KEY.search(k) and v and not v.startswith("$") and not k.upper().endswith("_FILE")
    ]
    if keys:
        return [_finding(
            "AEG-006", svc, "Secret stored in plain text in the Compose file", Severity.HIGH,
            "environment keys with literal values: " + ", ".join(keys) + " (values hidden)",
            "OWASP Docker Security Cheat Sheet: manage secrets with Docker secrets, not environment variables",
            "Move the value to a Docker secret or an untracked .env file, and rotate the exposed secret.",
        )]
    return []


def rule_host_network(svc: Service) -> list[Finding]:
    if svc.network_mode == "host":
        return [_finding(
            "AEG-007", svc, "Container shares the host network namespace", Severity.HIGH,
            "network_mode: host",
            CIS + "Ensure that the host's network namespace is not shared",
            "Remove network_mode: host and publish only the ports that are needed.",
        )]
    return []


def rule_unpinned_image(svc: Service) -> list[Finding]:
    if svc.has_build or not svc.image:
        return []
    ref = svc.image
    pinned = "@" in ref or (":" in ref.split("/")[-1] and not ref.endswith(":latest"))
    if pinned:
        return []
    return [_finding(
        "AEG-008", svc, "Image tag not pinned", Severity.LOW,
        f"image: {ref}",
        "Docker best practice: pin image versions or digests",
        "Pin a specific version (or a digest) so builds are reproducible and updates are deliberate.",
    )]


SENSITIVE_MOUNTS = {"/", "/etc", "/proc", "/sys", "/boot", "/dev", "/root", "/var/run"}
CREDENTIAL_MOUNT_PATTERNS = (
    "/run/containerd",
    "/var/run/containerd",
    "/var/run/crio",
    "/.ssh",
    "/.aws",
    "/.kube",
    "/etc/shadow",
    "/var/lib/kubelet",
)
SECRET_VALUE_PATTERNS = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub Token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("Stripe Live Key", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
    ("Private Key PEM", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("URL with embedded credentials", re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")),
]


def rule_host_namespaces(svc: Service) -> list[Finding]:
    shared = [f"{k}: host" for k, v in (("pid", svc.pid), ("ipc", svc.ipc)) if v == "host"]
    if shared:
        return [_finding(
            "AEG-009", svc, "Container shares the host PID/IPC namespace", Severity.HIGH,
            ", ".join(shared),
            CIS + "Ensure that the host's process namespace is not shared",
            "Remove 'pid: host' and 'ipc: host' so the container cannot see or signal host processes.",
        )]
    return []


def rule_sensitive_mounts(svc: Service) -> list[Finding]:
    hits = [v for v in svc.volumes if (v.split(":")[0].rstrip("/") or "/") in SENSITIVE_MOUNTS]
    if hits:
        return [_finding(
            "AEG-010", svc, "Sensitive host directory mounted", Severity.HIGH,
            "volumes: " + ", ".join(hits),
            CIS + "Ensure sensitive host system directories are not mounted on containers",
            "Mount only the specific subfolder the service needs, and read-only (:ro) whenever possible.",
        )]
    return []


def rule_confinement_disabled(svc: Service) -> list[Finding]:
    bad = [o for o in svc.security_opt if o.replace("=", ":").lower() in {"seccomp:unconfined", "apparmor:unconfined"}]
    if bad:
        return [_finding(
            "AEG-011", svc, "Seccomp/AppArmor confinement disabled", Severity.HIGH,
            "security_opt: " + ", ".join(bad),
            CIS + "Ensure that the default seccomp profile is not disabled",
            "Remove the 'unconfined' option and keep the default profile, or write a custom one.",
        )]
    return []


def rule_credential_mounts(svc: Service) -> list[Finding]:
    hits = [
        v for v in svc.volumes
        if any(pat in v.split(":")[0].replace("\\", "/") for pat in CREDENTIAL_MOUNT_PATTERNS)
    ]
    if hits:
        return [_finding(
            "AEG-012", svc, "Host credential or container runtime socket mounted", Severity.HIGH,
            "volumes: " + ", ".join(hits),
            CIS + "Ensure sensitive host system directories are not mounted on containers",
            "Remove host credential (.ssh, .aws, .kube) and runtime socket mounts; use scoped workload identities or secrets.",
        )]
    return []


def rule_secret_patterns(svc: Service) -> list[Finding]:
    hits: list[str] = []
    for k, v in svc.environment.items():
        if not v or v.startswith("$") or k.upper().endswith("_FILE"):
            continue
        if SECRET_KEY.search(k):
            continue  # Already covered by AEG-006
        matched = [label for label, rx in SECRET_VALUE_PATTERNS if rx.search(v)]
        if matched:
            hits.append(f"{k} ({', '.join(matched)})")
    if hits:
        return [_finding(
            "AEG-013", svc, "Embedded credential or token pattern in environment", Severity.HIGH,
            "environment keys matching token/credential patterns: " + ", ".join(hits) + " (values hidden)",
            "OWASP Secrets Management Cheat Sheet: never hardcode tokens or credential URLs in Compose files",
            "Move the credential to a Docker secret or untracked .env file and rotate the exposed token immediately.",
        )]
    return []


def rule_host_userns_cgroup(svc: Service) -> list[Finding]:
    shared = [f"{k}: host" for k, v in (("userns_mode", svc.userns_mode), ("cgroup", svc.cgroup)) if v == "host"]
    if shared:
        return [_finding(
            "AEG-014", svc, "Container shares host user or cgroup namespace", Severity.HIGH,
            ", ".join(shared),
            CIS + "Ensure that user namespace / cgroup namespace is isolated",
            "Remove 'userns_mode: host' and 'cgroup: host' to preserve container isolation boundaries.",
        )]
    return []


def rule_host_devices(svc: Service) -> list[Finding]:
    if svc.devices:
        return [_finding(
            "AEG-015", svc, "Host device mapped into container", Severity.MEDIUM,
            "devices: " + ", ".join(svc.devices),
            CIS + "Ensure host devices are not directly exposed to containers",
            "Remove direct host 'devices' mappings unless strictly required, and never expose raw disk or memory devices.",
        )]
    return []


RULES: list[Callable[[Service], list[Finding]]] = [
    rule_root_user, rule_privileged, rule_docker_socket, rule_exposed_ports,
    rule_capabilities, rule_plaintext_secrets, rule_host_network, rule_unpinned_image,
    rule_host_namespaces, rule_sensitive_mounts, rule_confinement_disabled,
    rule_credential_mounts, rule_secret_patterns, rule_host_userns_cgroup, rule_host_devices,
]


def run_all(asset: Asset) -> list[Finding]:
    findings = [f for svc in asset.services for rule in RULES for f in rule(svc)]
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.service, f.rule_id))
