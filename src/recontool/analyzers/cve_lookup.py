"""CVE lookup — match service versions from Nmap against NVD API v2."""

from __future__ import annotations

import time

import httpx

from recontool.utils.logging import get_logger
from recontool.utils.scoring import Finding, Severity

log = get_logger("cve")

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def lookup_cves(hosts: list[dict]) -> list[Finding]:
    """For each service with a product+version, query NVD for known CVEs."""
    findings = []
    seen_queries = set()

    for host in hosts:
        for port_info in host.get("ports", []):
            product = port_info.get("product", "").strip()
            version = port_info.get("version", "").strip()
            service = port_info.get("service", "")
            port = port_info.get("port", 0)

            if not product or not version:
                continue

            query_key = f"{product}:{version}"
            if query_key in seen_queries:
                continue
            seen_queries.add(query_key)

            log.info("nvd_query", product=product, version=version)
            cves = _query_nvd(product, version)

            for cve in cves:
                severity = _cvss_to_severity(cve["cvss"])
                findings.append(
                    Finding(
                        finding_type="cve",
                        title=f"{cve['id']} — {product} {version} on port {port}/{service}",
                        description=cve["description"],
                        severity=severity,
                        confidence=0.9,
                        cve_id=cve["id"],
                        cvss_score=cve["cvss"],
                        remediation=f"Update {product} to the latest patched version.",
                        metadata={"port": port, "service": service, "product": product, "version": version},
                    )
                )

            # Respect NVD rate limit (5 req/30s without API key)
            time.sleep(6)

    log.info("cve_lookup_done", total_cves=len(findings))
    return findings


def _query_nvd(product: str, version: str) -> list[dict]:
    """Query NVD API v2 for CVEs matching a product and version."""
    results = []
    try:
        params = {"keywordSearch": f"{product} {version}", "resultsPerPage": 5}
        resp = httpx.get(NVD_API, params=params, timeout=30)
        resp.raise_for_status()
        data = resp.json()

        for item in data.get("vulnerabilities", []):
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id", "")

            # Extract CVSS score (prefer v3.1, fallback to v3.0, then v2)
            cvss = 0.0
            metrics = cve_data.get("metrics", {})
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    cvss = metrics[key][0].get("cvssData", {}).get("baseScore", 0.0)
                    break

            # Extract description
            desc = ""
            for d in cve_data.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value", "")
                    break

            if cve_id:
                results.append({"id": cve_id, "cvss": cvss, "description": desc})

    except Exception as exc:
        log.warning("nvd_query_error", product=product, version=version, error=str(exc))

    return results


def _cvss_to_severity(cvss: float) -> Severity:
    """Convert CVSS score to severity level."""
    if cvss >= 9.0:
        return Severity.CRITICAL
    if cvss >= 7.0:
        return Severity.HIGH
    if cvss >= 4.0:
        return Severity.MEDIUM
    if cvss > 0:
        return Severity.LOW
    return Severity.INFO
