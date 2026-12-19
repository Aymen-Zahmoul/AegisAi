"""SARIF 2.1.0 report renderer for GitHub Code Scanning and CI/CD integration."""
from __future__ import annotations

import json

from aegisai.models import Finding, Severity

SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def render_sarif(source: str, findings: list[Finding]) -> str:
    """Render findings as a SARIF 2.1.0 JSON string."""
    rules_seen: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "help": {"text": f"{f.remediation} ({f.standard_ref})"},
                "defaultConfiguration": {"level": SARIF_LEVEL[f.severity]},
                "properties": {"severity": f.severity.value},
            }
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"[{f.service}] {f.title}. Evidence: {f.evidence}. Fix: {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": source.replace("\\", "/")},
                    "region": {"startLine": 1},
                }
            }],
        })

    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AegisAI",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/aegisai/aegisai",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2)
