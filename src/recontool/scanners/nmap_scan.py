"""Nmap port and service scanner."""

from __future__ import annotations

import nmap

from recontool.utils.logging import get_logger

log = get_logger("nmap")


def scan_target(target: str, arguments: str = "-sV -T4") -> dict:
    """Run an Nmap scan and return structured results."""
    log.info("nmap_scan_start", target=target, arguments=arguments)
    scanner = nmap.PortScanner()
    scanner.scan(target, arguments=arguments)

    hosts = []
    for host in scanner.all_hosts():
        ports = []
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                svc = scanner[host][proto][port]
                ports.append(
                    {
                        "port": port,
                        "protocol": proto,
                        "state": svc["state"],
                        "service": svc["name"],
                        "product": svc.get("product", ""),
                        "version": svc.get("version", ""),
                        "extra": svc.get("extrainfo", ""),
                    }
                )
        hosts.append(
            {
                "ip": host,
                "hostname": scanner[host].hostname(),
                "state": scanner[host].state(),
                "ports": ports,
            }
        )

    log.info("nmap_scan_done", hosts=len(hosts), total_ports=sum(len(h["ports"]) for h in hosts))
    return {"target": target, "hosts": hosts}
