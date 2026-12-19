"""Markdown report."""
from __future__ import annotations

from aegisai.models import AIAnalysis, Asset, Finding, Severity


def render(asset: Asset, findings: list[Finding], ai: AIAnalysis | None) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    lines = [
        "# AegisAI security report",
        "",
        f"Target: `{asset.source}` ({len(asset.services)} services)",
        "",
        "| Critical | High | Medium | Low |",
        "|---|---|---|---|",
        f"| {counts[Severity.CRITICAL]} | {counts[Severity.HIGH]} | {counts[Severity.MEDIUM]} | {counts[Severity.LOW]} |",
        "",
    ]
    if ai:
        lines += ["## AI analysis", "", ai.summary, ""]
        if ai.trace:
            lines += ["**How the agent worked:**", ""]
            lines += [f"{t['step']}. `{t['tool']}`: {t['summary']}" for t in ai.trace]
            lines += [""]
        for n, p in enumerate(ai.priorities, 1):
            lines += [
                f"### {n}. [{p.risk.value.upper()}] {', '.join(p.finding_ids)}",
                "",
                f"**Why it matters:** {p.why}",
                "",
                f"**Fix:** {p.fix}",
                "",
            ]
    lines += ["## Findings", ""]
    if not findings:
        lines.append("No findings.")
    for f in findings:
        lines += [
            f"### [{f.severity.value.upper()}] {f.title} ({f.service})",
            "",
            f"- ID: `{f.id}`",
            f"- Evidence: {f.evidence}",
            f"- Reference: {f.standard_ref}",
            f"- Remediation: {f.remediation}",
            "",
        ]
    return "\n".join(lines)
