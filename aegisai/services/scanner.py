"""Application service layer: orchestrates collectors, rules, RAG/AI, autofix, history, and telemetry."""
from __future__ import annotations

import sqlite3
import tempfile
from pathlib import Path

import yaml

from aegisai.agent.advisor import AIUnavailable, analyze
from aegisai.autofix import harden
from aegisai.collectors.compose import collect_compose
from aegisai.collectors.docker_live import collect_live_docker
from aegisai.collectors.dockerfile import is_dockerfile_text, parse_dockerfile_text
from aegisai.collectors.k8s import is_k8s_text, parse_k8s_text
from aegisai.collectors.telemetry import collect_telemetry, detect_anomalies
from aegisai.history import list_container_metrics, record_container_metric, record_scan
from aegisai.models import Asset, Finding, Severity
from aegisai.reports.markdown import render as render_markdown
from aegisai.reports.sarif import render_sarif
from aegisai.rules.analysis import find_chains, risk_score
from aegisai.rules.compose_rules import run_all
from aegisai.rules.dockerfile_rules import run_dockerfile_rules
from aegisai.rules.env_rules import is_env_text, parse_env_text, run_env_rules
from aegisai.sandbox import simulate_blast_radius


def safe_autofix(text: str) -> dict | None:
    try:
        fix = harden(text)
    except (ValueError, yaml.YAMLError):
        return None
    return fix if fix["applied"] else None


def _apply_filters(
    findings: list[Finding],
    profile: str = "prod",
    ignored_ids: list[str] | None = None,
) -> tuple[list[Finding], int]:
    """Filter findings by Dev/Prod profile and user-ignored IDs."""
    ignored = set(ignored_ids or [])
    out: list[Finding] = []
    skipped = 0
    for f in findings:
        if f.id in ignored:
            skipped += 1
            continue
        if profile == "dev":
            if f.rule_id in {"AEG-008", "AEG-DF-001"}:
                skipped += 1
                continue
            if f.rule_id == "AEG-004" and f.severity == Severity.MEDIUM:
                skipped += 1
                continue
        out.append(f)
    return out, skipped


def scan_rules_only(
    text: str,
    source: str = "pasted Compose file",
    save_history: bool = True,
    profile: str = "prod",
    ignored_ids: list[str] | None = None,
    gitignore_text: str | None = None,
) -> tuple[dict, Asset, list[Finding]]:
    """Run deterministic collectors and rule checks without calling any LLM."""
    if source.lower().startswith("dockerfile") or is_dockerfile_text(text):
        kind = "dockerfile"
        df_source = "pasted Dockerfile" if source == "pasted Compose file" else source
        asset, df_data = parse_dockerfile_text(text, source=df_source)
        findings = run_dockerfile_rules(df_data)
        source = df_source
        chains, fix = [], None
    elif is_k8s_text(text):
        kind = "kubernetes"
        k8s_source = "pasted Kubernetes manifest" if source == "pasted Compose file" else source
        asset = parse_k8s_text(text, source=k8s_source)
        findings = run_all(asset)
        source = k8s_source
        chains, fix = find_chains(findings), None
    elif is_env_text(text, source):
        kind = "env"
        env_source = ".env" if source == "pasted Compose file" else source
        asset = parse_env_text(text, source=env_source)
        findings = run_env_rules(asset, gitignore_text=gitignore_text)
        source = env_source
        chains, fix = [], None
    else:
        kind = "compose"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "compose.yml"
            path.write_text(text, encoding="utf-8")
            asset = collect_compose(path)
        asset.source = source
        findings = run_all(asset)
        chains = find_chains(findings)
        fix = safe_autofix(text)

    findings, ignored_count = _apply_filters(findings, profile=profile, ignored_ids=ignored_ids)
    counts = {s.value: sum(1 for f in findings if f.severity == s) for s in Severity}
    risk = risk_score(findings)
    if save_history:
        try:
            record_scan(source, len(asset.services), risk, counts, [f.id for f in findings])
        except (OSError, sqlite3.Error):
            pass

    images = sorted({s.image for s in asset.services if s.image})
    payload = {
        "kind": kind,
        "profile": profile,
        "source": source,
        "services": len(asset.services),
        "images": images,
        "ignored_count": ignored_count,
        "counts": counts,
        "risk": risk,
        "blast_radius": simulate_blast_radius(findings),
        "chains": chains,
        "fix": fix,
        "findings": [f.model_dump(mode="json") for f in findings],
        "ai": None,
        "ai_error": None,
        "markdown": render_markdown(asset, findings, None),
        "sarif": render_sarif(source, findings),
    }
    return payload, asset, findings


def scan_text(
    text: str,
    use_ai: bool = True,
    provider: str | None = None,
    model: str | None = None,
    source: str = "pasted Compose file",
    save_history: bool = True,
    profile: str = "prod",
    ignored_ids: list[str] | None = None,
) -> dict:
    """Run deterministic rules and optional AI analysis, returning the full scan result."""
    base, asset, findings = scan_rules_only(
        text, source=source, save_history=save_history, profile=profile, ignored_ids=ignored_ids
    )
    if use_ai:
        try:
            ai = analyze(asset, findings, provider, model, text)
            if ai:
                base["ai"] = ai.model_dump(mode="json")
                base["markdown"] = render_markdown(asset, findings, ai)
        except (AIUnavailable, ValueError) as exc:
            base["ai_error"] = str(exc)
    return base


def scan_workspace(files: list[dict], profile: str = "prod", ignored_ids: list[str] | None = None) -> dict:
    """Scan up to 50 Compose, Dockerfile, Kubernetes, or .env files from a folder/workspace."""
    scanned = []
    skipped = 0
    all_findings: list[Finding] = []
    total_services = 0

    gitignore_text: str | None = None
    for item in files:
        p = str(item.get("path") or "").replace("\\", "/")
        if p.endswith(".gitignore") and isinstance(item.get("content"), str):
            gitignore_text = item["content"]
            break

    for item in files[:50]:
        rel = str(item.get("path") or "compose.yml")
        content = item.get("content")
        if not isinstance(content, str) or not content.strip() or rel.endswith(".gitignore"):
            skipped += 1
            continue
        try:
            res, _, findings = scan_rules_only(
                content,
                source=rel,
                save_history=False,
                profile=profile,
                ignored_ids=ignored_ids,
                gitignore_text=gitignore_text,
            )
        except (ValueError, yaml.YAMLError):
            skipped += 1
            continue
        total_services += res["services"]
        all_findings.extend(findings)
        scanned.append({
            "path": rel,
            **{
                k: res[k]
                for k in ("kind", "services", "images", "ignored_count", "counts", "risk", "blast_radius", "chains", "fix", "findings", "markdown", "sarif")
            },
        })

    if not scanned:
        raise ValueError("No valid Compose, Dockerfile, Kubernetes, or .env files found in the selected folder.")

    agg_counts = {s.value: sum(1 for f in all_findings if f.severity == s) for s in Severity}
    agg_risk = risk_score(all_findings)
    try:
        record_scan(f"workspace ({len(scanned)} files)", total_services, agg_risk, agg_counts, [f.id for f in all_findings])
    except (OSError, sqlite3.Error):
        pass
    return {
        "files_scanned": len(scanned),
        "files_skipped": skipped,
        "services": total_services,
        "counts": agg_counts,
        "risk": agg_risk,
        "files": scanned,
    }


def scan_live_containers() -> dict:
    """Inspect running Docker containers and return findings, blast radius, and reports."""
    asset = collect_live_docker()
    findings = run_all(asset)
    counts = {s.value: sum(1 for f in findings if f.severity == s) for s in Severity}
    risk = risk_score(findings)
    try:
        record_scan(asset.source, len(asset.services), risk, counts, [f.id for f in findings])
    except (OSError, sqlite3.Error):
        pass
    return {
        "kind": "docker-live",
        "source": asset.source,
        "services": len(asset.services),
        "images": sorted({s.image for s in asset.services if s.image}),
        "counts": counts,
        "risk": risk,
        "blast_radius": simulate_blast_radius(findings),
        "chains": find_chains(findings),
        "fix": None,
        "findings": [f.model_dump(mode="json") for f in findings],
        "ai": None,
        "ai_error": None,
        "markdown": render_markdown(asset, findings, None),
        "sarif": render_sarif(asset.source, findings),
    }


def get_live_telemetry() -> list[dict]:
    """Collect container telemetry, attach anomaly alerts, and persist snapshots."""
    rows = collect_telemetry()
    for row in rows:
        try:
            hist = list_container_metrics(row["name"], limit=5)
            row["alerts"] = detect_anomalies(row, hist)
            record_container_metric(row)
        except (OSError, sqlite3.Error):
            row["alerts"] = []
    return rows
