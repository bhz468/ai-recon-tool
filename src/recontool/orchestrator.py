"""Orchestrator — ties scanners, analyzers and reporting together."""

from __future__ import annotations

from recontool.analyzers.cve_lookup import lookup_cves
from recontool.analyzers.llm_analyzer import analyze_with_llm
from recontool.scanners.dns_enum import resolve_all
from recontool.scanners.nmap_scan import scan_target
from recontool.scanners.shodan_lookup import lookup_ip
from recontool.utils.logging import get_logger
from recontool.utils.scoring import Finding, compute_overall_risk

log = get_logger("orchestrator")


def run_recon(
    target: str,
    *,
    nmap_args: str = "-sV -T4",
    enable_shodan: bool = True,
    enable_dns: bool = True,
    enable_cve: bool = True,
    enable_llm: bool = True,
) -> dict:
    """Run the full reconnaissance pipeline and return a unified report dict."""
    log.info("recon_start", target=target)
    report: dict = {"target": target, "modules": {}, "findings": [], "risk": {}}

    # 1 — Nmap scan (always runs)
    nmap_results = scan_target(target, arguments=nmap_args)
    report["modules"]["nmap"] = nmap_results

    # 2 — DNS enumeration
    if enable_dns:
        dns_results = resolve_all(target)
        report["modules"]["dns"] = dns_results

    # 3 — Shodan enrichment
    if enable_shodan:
        from recontool.scanners.shodan_lookup import resolve_target

        resolved_ip = resolve_target(target)
        if resolved_ip:
            shodan_results = lookup_ip(resolved_ip)
            report["modules"]["shodan"] = shodan_results
        else:
            log.warning("shodan_skip", reason="could not resolve target to public IP")

    # 4 — CVE lookup from Nmap results
    all_findings: list[Finding] = []
    if enable_cve:
        cve_findings = lookup_cves(nmap_results.get("hosts", []))
        all_findings.extend(cve_findings)

    # 5 — LLM analysis
    if enable_llm:
        llm_findings = analyze_with_llm(nmap_results)
        all_findings.extend(llm_findings)

    # 6 — Compute risk score
    report["findings"] = [_finding_to_dict(f) for f in all_findings]
    report["risk"] = compute_overall_risk(all_findings)

    log.info(
        "recon_done",
        target=target,
        total_findings=len(all_findings),
        grade=report["risk"].get("grade", "?"),
    )
    return report


def _finding_to_dict(f: Finding) -> dict:
    """Serialize a Finding to a plain dict for JSON output."""
    return {
        "type": f.finding_type,
        "title": f.title,
        "description": f.description,
        "severity": f.severity.value,
        "confidence": f.confidence,
        "cve_id": f.cve_id,
        "cvss_score": f.cvss_score,
        "risk_score": f.risk_score,
        "remediation": f.remediation,
        "metadata": f.metadata,
    }
