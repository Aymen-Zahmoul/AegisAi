"""Optional Trivy CLI integration for container image CVE scanning."""
from __future__ import annotations

import json
import shutil
import subprocess


def scan_images_cves(images: list[str]) -> dict:
    """Scan unique container images for HIGH/CRITICAL CVEs using Trivy if installed."""
    cli = shutil.which("trivy")
    if not cli:
        return {
            "available": False,
            "error": "Trivy CLI not found on PATH. Install Trivy (https://trivy.dev) to enable image CVE scanning.",
            "results": [],
        }

    unique = list(dict.fromkeys(img for img in images if img and img != "scratch"))[:8]
    results: list[dict] = []
    for img in unique:
        try:
            proc = subprocess.run(
                [cli, "image", "--format", "json", "--severity", "HIGH,CRITICAL", "--quiet", img],
                capture_output=True,
                text=True,
                timeout=90,
            )
        except subprocess.TimeoutExpired:
            results.append({"image": img, "error": "Trivy scan timed out", "cves": []})
            continue

        if proc.returncode != 0:
            results.append({"image": img, "error": proc.stderr.strip() or "Trivy failed", "cves": []})
            continue

        try:
            data = json.loads(proc.stdout or "{}")
        except ValueError:
            results.append({"image": img, "error": "Invalid Trivy JSON output", "cves": []})
            continue

        cves: list[dict] = []
        for target in data.get("Results") or []:
            for v in target.get("Vulnerabilities") or []:
                cves.append({
                    "id": v.get("VulnerabilityID", ""),
                    "pkg": v.get("PkgName", ""),
                    "installed": v.get("InstalledVersion", ""),
                    "fixed": v.get("FixedVersion", ""),
                    "severity": str(v.get("Severity", "HIGH")).lower(),
                    "title": v.get("Title", ""),
                })
        results.append({"image": img, "count": len(cves), "cves": cves[:25]})

    return {"available": True, "results": results}
