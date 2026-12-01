"""Shodan API enrichment for public IPs."""

from __future__ import annotations

import os
import socket

import shodan
from dotenv import load_dotenv

from recontool.utils.logging import get_logger

log = get_logger("shodan")

load_dotenv()


def is_public_ip(ip: str) -> bool:
    """Check if an IP address is public (not private/reserved)."""
    try:
        addr = socket.inet_aton(ip)
        first = addr[0]
        if first == 10:
            return False
        if first == 172 and 16 <= addr[1] <= 31:
            return False
        if first == 192 and addr[1] == 168:
            return False
        return first != 127
    except OSError:
        return False


def resolve_target(target: str) -> str | None:
    """Resolve a hostname to an IP address."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        log.warning("dns_resolution_failed", target=target)
        return None


def lookup_ip(ip: str) -> dict | None:
    """Query Shodan for information about a public IP."""
    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key:
        log.warning("shodan_api_key_missing")
        return None

    if not is_public_ip(ip):
        log.info("shodan_skip_private", ip=ip)
        return None

    try:
        api = shodan.Shodan(api_key)
        result = api.host(ip)
        data = {
            "ip": result.get("ip_str"),
            "org": result.get("org", "N/A"),
            "os": result.get("os", "N/A"),
            "ports": result.get("ports", []),
            "vulns": list(result.get("vulns", [])),
            "last_update": result.get("last_update", ""),
        }
        log.info("shodan_lookup_done", ip=ip, vulns=len(data["vulns"]))
        return data
    except shodan.APIError as exc:
        log.warning("shodan_api_error", ip=ip, error=str(exc))
        return None
