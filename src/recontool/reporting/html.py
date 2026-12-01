"""HTML report generator — produces a self-contained security report."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path


def generate_html_report(report: dict, output_path: Path) -> None:
    """Generate a styled HTML report from the recon results."""
    target = report.get("target", "unknown")
    risk = report.get("risk", {})
    findings = report.get("findings", [])
    generated = datetime.now(tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    grade = risk.get("grade", "?")
    score = risk.get("score", 0)
    total = risk.get("total_findings", 0)
    by_sev = risk.get("by_severity", {})

    grade_color = {
        "A": "#22c55e",
        "B": "#84cc16",
        "C": "#eab308",
        "D": "#f97316",
        "F": "#ef4444",
    }.get(grade, "#6b7280")

    sev_colors = {
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#eab308",
        "low": "#3b82f6",
        "info": "#6b7280",
    }

    # Build findings rows
    rows = ""
    for f in findings:
        sev = f.get("severity", "info")
        color = sev_colors.get(sev, "#6b7280")
        rows += f"""
        <tr>
            <td><span class="badge" style="background:{color}">{sev.upper()}</span></td>
            <td><strong>{_esc(f.get("title", ""))}</strong></td>
            <td>{_esc(f.get("cve_id", "-"))}</td>
            <td>{f.get("cvss_score", "-")}</td>
            <td>{_esc(f.get("remediation", "-"))}</td>
        </tr>"""

    # Build severity summary
    sev_summary = ""
    for sev in ("critical", "high", "medium", "low", "info"):
        count = by_sev.get(sev, 0)
        if count:
            color = sev_colors[sev]
            sev_summary += f'<span class="badge" style="background:{color}">{sev.upper()}: {count}</span> '

    # Hosts / ports summary
    hosts_html = ""
    nmap_data = report.get("modules", {}).get("nmap", {})
    for host in nmap_data.get("hosts", []):
        hosts_html += f"<h3>{_esc(host['ip'])} ({_esc(host.get('hostname', ''))})</h3><table><tr><th>Port</th><th>State</th><th>Service</th><th>Product</th><th>Version</th></tr>"
        for p in host.get("ports", []):
            hosts_html += f"<tr><td>{p['port']}/{p['protocol']}</td><td>{p['state']}</td><td>{_esc(p['service'])}</td><td>{_esc(p.get('product', ''))}</td><td>{_esc(p.get('version', ''))}</td></tr>"
        hosts_html += "</table>"

    # DNS summary
    dns_html = ""
    dns_data = report.get("modules", {}).get("dns", {})
    if dns_data:
        dns_html = "<h2>DNS Enumeration</h2><ul>"
        fwd = dns_data.get("forward", "")
        if fwd:
            dns_html += f"<li><strong>Forward</strong>: {_esc(str(fwd))}</li>"
        rev = dns_data.get("reverse", "")
        if rev:
            dns_html += f"<li><strong>Reverse</strong>: {_esc(str(rev))}</li>"
        subs = dns_data.get("subdomains", [])
        if subs:
            sub_list = ", ".join(_esc(s["subdomain"]) if isinstance(s, dict) else _esc(str(s)) for s in subs)
            dns_html += f"<li><strong>Subdomains ({len(subs)})</strong>: {sub_list}</li>"
        dns_html += "</ul>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon Report — {_esc(target)}</title>
<style>
  :root {{ --bg: #0f172a; --card: #1e293b; --text: #e2e8f0; --muted: #94a3b8; }}
  * {{ margin: 0; padding: 0; box-sizing: border-box; }}
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); padding: 2rem; }}
  .container {{ max-width: 1100px; margin: auto; }}
  h1 {{ font-size: 1.8rem; margin-bottom: .5rem; }}
  h2 {{ font-size: 1.3rem; margin: 2rem 0 1rem; border-bottom: 1px solid #334155; padding-bottom: .5rem; }}
  h3 {{ font-size: 1.1rem; margin: 1.5rem 0 .5rem; color: #93c5fd; }}
  .meta {{ color: var(--muted); margin-bottom: 2rem; }}
  .grade-box {{ display: inline-flex; align-items: center; gap: 1rem; background: var(--card); padding: 1.5rem 2rem; border-radius: 12px; margin-bottom: 1rem; }}
  .grade {{ font-size: 3rem; font-weight: 800; }}
  .badge {{ display: inline-block; padding: 2px 10px; border-radius: 6px; color: #fff; font-size: .8rem; font-weight: 600; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
  th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #334155; }}
  th {{ color: var(--muted); font-size: .85rem; text-transform: uppercase; }}
  ul {{ padding-left: 1.5rem; }}
  li {{ margin: .3rem 0; }}
  .footer {{ margin-top: 3rem; color: var(--muted); font-size: .85rem; text-align: center; }}
</style>
</head>
<body>
<div class="container">
  <h1>Recon Report</h1>
  <p class="meta">Target: <strong>{_esc(target)}</strong> &mdash; {generated}</p>

  <div class="grade-box">
    <span class="grade" style="color:{grade_color}">{grade}</span>
    <div>
      <div>Risk Score: <strong>{score}/10</strong></div>
      <div>{total} finding(s) &nbsp; {sev_summary}</div>
    </div>
  </div>

  <h2>Open Ports &amp; Services</h2>
  {hosts_html if hosts_html else "<p>No hosts discovered.</p>"}

  {dns_html}

  <h2>Findings</h2>
  {"<table><tr><th>Severity</th><th>Finding</th><th>CVE</th><th>CVSS</th><th>Remediation</th></tr>" + rows + "</table>" if rows else "<p>No findings.</p>"}

  <div class="footer">Generated by AI Recon Tool</div>
</div>
</body>
</html>"""

    output_path.write_text(html, encoding="utf-8")


def _esc(text: str) -> str:
    """Escape HTML special characters."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
