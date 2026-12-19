"""Benchmark AegisAI rule detection (and optional AI model quality) against lab/expected.json."""
from __future__ import annotations

import json
import time
from pathlib import Path

from aegisai.agent.advisor import AIUnavailable, analyze
from aegisai.collectors.compose import collect_compose
from aegisai.rules.compose_rules import run_all


def run_benchmark(lab_dir: Path, use_ai: bool = False, model: str | None = None) -> dict:
    """Compare rule engine output against lab/expected.json and return metrics."""
    expected_path = lab_dir / "expected.json"
    expected_map: dict[str, list[str]] = json.loads(expected_path.read_text(encoding="utf-8"))

    results: list[dict] = []
    tp = fp = fn = 0

    for filename, exp_ids in expected_map.items():
        target = lab_dir / filename
        t0 = time.perf_counter()
        asset = collect_compose(target)
        findings = run_all(asset)
        rule_ms = round((time.perf_counter() - t0) * 1000, 2)

        got = {f.id for f in findings}
        exp = set(exp_ids)
        file_tp = len(got & exp)
        file_fp = sorted(got - exp)
        file_fn = sorted(exp - got)
        tp += file_tp
        fp += len(file_fp)
        fn += len(file_fn)

        entry: dict = {
            "file": filename,
            "expected": len(exp),
            "detected": len(got),
            "false_positives": file_fp,
            "false_negatives": file_fn,
            "rule_ms": rule_ms,
        }

        if use_ai and findings:
            t1 = time.perf_counter()
            try:
                ai = analyze(asset, findings, None, model)
                entry["ai_ok"] = True
                entry["ai_priorities"] = len(ai.priorities)
                entry["ai_ms"] = round((time.perf_counter() - t1) * 1000, 1)
            except (AIUnavailable, ValueError) as exc:
                entry["ai_ok"] = False
                entry["ai_error"] = str(exc)
        results.append(entry)

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "files": results,
    }
