"""CLI entry point using Click."""

from __future__ import annotations

from pathlib import Path

import click

from recontool.orchestrator import run_recon
from recontool.reporting.html import generate_html_report
from recontool.reporting.json_report import save_json_report


@click.command()
@click.argument("target")
@click.option("--nmap-args", default="-sV -T4", help="Nmap arguments.")
@click.option("--no-shodan", is_flag=True, help="Skip Shodan lookup.")
@click.option("--no-dns", is_flag=True, help="Skip DNS enumeration.")
@click.option("--no-cve", is_flag=True, help="Skip CVE lookup.")
@click.option("--no-llm", is_flag=True, help="Skip LLM analysis.")
@click.option("-o", "--output", default="report", help="Output directory for reports.")
@click.option("--json-only", is_flag=True, help="Only generate JSON report.")
def main(
    target: str,
    nmap_args: str,
    no_shodan: bool,
    no_dns: bool,
    no_cve: bool,
    no_llm: bool,
    output: str,
    json_only: bool,
) -> None:
    """AI Recon Tool — automated reconnaissance with CVE lookup and LLM analysis."""
    click.echo(f"🔍 Starting recon on {target}...\n")

    report = run_recon(
        target,
        nmap_args=nmap_args,
        enable_shodan=not no_shodan,
        enable_dns=not no_dns,
        enable_cve=not no_cve,
        enable_llm=not no_llm,
    )

    # Create output directory
    out_dir = Path(output)
    out_dir.mkdir(parents=True, exist_ok=True)

    # Save JSON report
    json_path = out_dir / "report.json"
    save_json_report(report, json_path)
    click.echo(f"📄 JSON report saved to {json_path}")

    # Save HTML report
    if not json_only:
        html_path = out_dir / "report.html"
        generate_html_report(report, html_path)
        click.echo(f"🌐 HTML report saved to {html_path}")

    # Print summary
    risk = report.get("risk", {})
    click.echo(f"\n{'=' * 50}")
    click.echo(f"  Risk Grade: {risk.get('grade', '?')}  |  Score: {risk.get('score', 0)}/10")
    click.echo(f"  Findings: {risk.get('total_findings', 0)}")
    for sev, count in risk.get("by_severity", {}).items():
        click.echo(f"    {sev.upper()}: {count}")
    click.echo(f"{'=' * 50}")


if __name__ == "__main__":
    main()
