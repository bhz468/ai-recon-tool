"""DNS enumeration — resolve, reverse lookup, and common subdomain discovery."""

from __future__ import annotations

import socket

from recontool.utils.logging import get_logger

log = get_logger("dns")

COMMON_SUBDOMAINS = [
    "www",
    "mail",
    "ftp",
    "admin",
    "vpn",
    "remote",
    "webmail",
    "ns1",
    "ns2",
    "smtp",
    "pop",
    "imap",
    "api",
    "dev",
    "staging",
    "test",
    "portal",
    "cdn",
    "cloud",
    "git",
    "ci",
    "monitor",
    "dashboard",
    "login",
    "sso",
    "auth",
    "db",
    "mysql",
    "postgres",
]


def resolve_all(target: str) -> dict:
    """Full DNS enumeration: forward, reverse, and subdomain brute."""
    results = {
        "target": target,
        "forward": _forward_lookup(target),
        "reverse": None,
        "subdomains": [],
    }

    # Reverse lookup on the resolved IP
    if results["forward"]:
        results["reverse"] = _reverse_lookup(results["forward"])

    # Subdomain brute-force (only if target looks like a domain)
    if "." in target and not _is_ip(target):
        results["subdomains"] = _subdomain_brute(target)

    log.info(
        "dns_enum_done",
        target=target,
        resolved=results["forward"],
        subdomains_found=len(results["subdomains"]),
    )
    return results


def _forward_lookup(target: str) -> str | None:
    """Resolve hostname to IP."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def _reverse_lookup(ip: str) -> str | None:
    """Reverse DNS lookup."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except (socket.herror, socket.gaierror):
        return None


def _subdomain_brute(domain: str) -> list[dict]:
    """Try common subdomains and return those that resolve."""
    found = []
    base = _get_base_domain(domain)

    for sub in COMMON_SUBDOMAINS:
        fqdn = f"{sub}.{base}"
        try:
            ip = socket.gethostbyname(fqdn)
            found.append({"subdomain": fqdn, "ip": ip})
            log.debug("subdomain_found", fqdn=fqdn, ip=ip)
        except socket.gaierror:
            continue

    return found


def _get_base_domain(domain: str) -> str:
    """Extract the registrable base domain (last two parts)."""
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def _is_ip(target: str) -> bool:
    """Check if target is an IP address."""
    try:
        socket.inet_aton(target)
        return True
    except OSError:
        return False
