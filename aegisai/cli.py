"""Command line interface."""
from __future__ import annotations

import sys
from pathlib import Path

import typer

from aegisai.agent.advisor import AIUnavailable, analyze
from aegisai.collectors.compose import collect_compose
from aegisai.collectors.dockerfile import collect_dockerfile, is_dockerfile_text
from aegisai.collectors.k8s import collect_k8s, is_k8s_text
from aegisai.models import SEVERITY_ORDER, Severity
from aegisai.reports.markdown import render
from aegisai.reports.pdf import render_pdf
from aegisai.reports.sarif import render_sarif
from aegisai.rules.compose_rules import run_all
from aegisai.rules.dockerfile_rules import run_dockerfile_rules
from aegisai.rules.env_rules import is_env_text, parse_env_text, run_env_rules

app = typer.Typer(help="AegisAI: audits infrastructure configuration and explains how to fix it.", no_args_is_help=True)


@app.callback()
def _main() -> None:
    """AegisAI command line."""


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="Docker Compose file or Dockerfile to audit"),
    out: Path = typer.Option(None, "--out", "-o", help="Write the report to this file"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Run the rule engine only"),
    provider: str = typer.Option(None, "--provider", "-p", help="ollama (free, local, default) or anthropic"),
    model: str = typer.Option(None, "--model", "-m", help="Model name (default: qwen2.5:7b for ollama)"),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown, sarif, or pdf"),
    fail_on: Severity = typer.Option(None, "--fail-on", help="Exit with code 2 if any finding meets this severity"),
) -> None:
    """Scan a Docker Compose file or Dockerfile (read-only)."""
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    raw = path.read_text(encoding="utf-8")
    if path.name.lower().startswith("dockerfile") or is_dockerfile_text(raw):
        asset, df_data = collect_dockerfile(path)
        findings = run_dockerfile_rules(df_data)
    elif is_k8s_text(raw):
        asset = collect_k8s(path)
        findings = run_all(asset)
    elif is_env_text(raw, str(path)):
        asset = parse_env_text(raw, source=str(path))
        gi = path.parent / ".gitignore"
        findings = run_env_rules(asset, gitignore_text=gi.read_text(encoding="utf-8") if gi.is_file() else None)
    else:
        asset = collect_compose(path)
        findings = run_all(asset)

    ai = None
    if not no_ai:
        try:
            ai = analyze(asset, findings, provider, model, raw)
        except (AIUnavailable, ValueError) as exc:
            typer.echo(f"[warning] AI analysis skipped: {exc}", err=True)

    if fmt.lower() == "pdf":
        pdf_bytes = render_pdf(asset, findings, ai)
        target_out = out or Path("aegisai-report.pdf")
        target_out.write_bytes(pdf_bytes)
        typer.echo(f"{len(findings)} findings. PDF report written to {target_out}")
    else:
        report = render_sarif(str(path), findings) if fmt.lower() == "sarif" else render(asset, findings, ai)
        if out:
            out.write_text(report, encoding="utf-8")
            typer.echo(f"{len(findings)} findings. Report written to {out}")
        else:
            typer.echo(report)

    if fail_on is not None:
        cutoff = SEVERITY_ORDER[fail_on]
        if any(SEVERITY_ORDER[f.severity] <= cutoff for f in findings):
            raise typer.Exit(code=2)


@app.command()
def fix(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="Docker Compose file to harden"),
    out: Path = typer.Option(None, "--out", "-o", help="Write the hardened copy here (never the original)"),
) -> None:
    """Generate a hardened copy of a Compose file and show the differences."""
    from aegisai.autofix import harden

    result = harden(path.read_text(encoding="utf-8"))
    if not result["applied"]:
        typer.echo("Nothing to fix automatically.")
        return
    typer.echo(result["diff"])
    typer.echo("Applied:")
    for item in result["applied"]:
        typer.echo(f"  - {item}")
    after = result["risk_after"]
    typer.echo(f"Score after fix: {after['score']}/100 (grade {after['grade']}). "
               f"{result['remaining']} findings left: they need a change only you can make.")
    typer.echo("Review before use: removing a mount or a port binding can change how the app behaves.")
    if out:
        if out.resolve() == path.resolve():
            raise typer.BadParameter("refusing to overwrite the original file")
        out.write_text(result["yaml"], encoding="utf-8")
        typer.echo(f"Hardened file written to {out}")


@app.command()
def ui(
    port: int = typer.Option(8765, "--port", help="Local port"),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not open the browser"),
) -> None:
    """Open the local web interface (127.0.0.1 only)."""
    from aegisai.server import serve

    serve(port=port, open_browser=not no_browser)


@app.command()
def desktop() -> None:
    """Launch AegisAI as a native desktop application."""
    from aegisai.desktop import launch

    try:
        launch()
    except RuntimeError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=1)


@app.command()
def benchmark(
    lab_dir: Path = typer.Option(Path("lab"), "--lab", help="Path to lab directory containing expected.json"),
    ai: bool = typer.Option(False, "--ai", help="Also benchmark local AI model reliability and latency"),
    model: str = typer.Option(None, "--model", "-m", help="Ollama model name to benchmark"),
) -> None:
    """Measure detection precision/recall on the lab targets."""
    import json
    from aegisai.benchmark import run_benchmark

    report = run_benchmark(lab_dir, use_ai=ai, model=model)
    typer.echo(json.dumps(report, indent=2))
    if report["false_positives"] or report["false_negatives"]:
        raise typer.Exit(code=1)


@app.command()
def sandbox(
    path: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True, help="Compose file to validate/test in an isolated sandbox"),
    start: bool = typer.Option(False, "--start", help="Start containers briefly in an isolated project, inspect status, and tear down"),
) -> None:
    """Validate (and optionally dry-start) a Compose file in an isolated sandbox."""
    import json
    from aegisai.sandbox import test_compose_sandbox

    res = test_compose_sandbox(path.read_text(encoding="utf-8"), start_containers=start)
    typer.echo(json.dumps(res, indent=2))
    if res.get("valid") is False or (start and not res.get("started")):
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
