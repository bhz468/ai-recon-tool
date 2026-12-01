"""LLM-powered analysis using Ollama (Llama 3.2 3B)."""

from __future__ import annotations

import json

import httpx

from recontool.utils.logging import get_logger
from recontool.utils.scoring import Finding, Severity

log = get_logger("llm")

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:3b"

SYSTEM_PROMPT = """You are a cybersecurity analyst. Analyze the scan data provided and return a JSON array of findings.
Each finding must have:
- "title": short description of the issue
- "description": detailed explanation
- "severity": one of "critical", "high", "medium", "low", "info"
- "remediation": recommended fix

Focus on: open ports that shouldn't be exposed, outdated services, weak configurations, known vulnerable versions.
Return ONLY valid JSON — no markdown, no explanation."""


def analyze_with_llm(scan_data: dict) -> list[Finding]:
    """Send scan results to Ollama and parse findings from the response."""
    prompt = f"{SYSTEM_PROMPT}\n\nScan data:\n{json.dumps(scan_data, indent=2)}"

    log.info("llm_analysis_start", model=MODEL)
    try:
        resp = httpx.post(
            OLLAMA_URL,
            json={"model": MODEL, "prompt": prompt, "stream": False},
            timeout=120,
        )
        resp.raise_for_status()
        raw = resp.json().get("response", "")
    except httpx.ConnectError:
        log.warning("ollama_not_running")
        return [
            Finding(
                finding_type="llm",
                title="LLM analysis unavailable",
                description="Ollama is not running. Start it with: ollama serve",
                severity=Severity.INFO,
                confidence=1.0,
                remediation="Install and start Ollama, then pull the model: ollama pull llama3.2:3b",
            )
        ]
    except Exception as exc:
        log.error("llm_request_failed", error=str(exc))
        return []

    return _parse_llm_response(raw)


def _parse_llm_response(raw: str) -> list[Finding]:
    """Extract JSON findings from LLM response text."""
    # Try to find JSON array in the response
    text = raw.strip()
    start = text.find("[")
    end = text.rfind("]")

    if start == -1 or end == -1:
        log.warning("llm_no_json_found")
        return []

    try:
        items = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        log.warning("llm_json_parse_error", error=str(exc))
        return []

    findings = []
    severity_map = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
        "info": Severity.INFO,
    }

    for item in items:
        sev = severity_map.get(item.get("severity", "info").lower(), Severity.INFO)
        findings.append(
            Finding(
                finding_type="llm",
                title=item.get("title", "Unnamed finding"),
                description=item.get("description", ""),
                severity=sev,
                confidence=0.7,
                remediation=item.get("remediation", ""),
            )
        )

    log.info("llm_analysis_done", findings=len(findings))
    return findings
