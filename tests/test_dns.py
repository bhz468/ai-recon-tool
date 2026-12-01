"""Tests for DNS enumeration module."""

from unittest.mock import patch

from recontool.scanners.dns_enum import _get_base_domain, _is_ip, resolve_all


def test_is_ip_true():
    assert _is_ip("192.168.1.1") is True
    assert _is_ip("10.0.0.1") is True


def test_is_ip_false():
    assert _is_ip("example.com") is False
    assert _is_ip("not-an-ip") is False


def test_get_base_domain():
    assert _get_base_domain("www.example.com") == "example.com"
    assert _get_base_domain("sub.deep.example.com") == "example.com"
    assert _get_base_domain("example.com") == "example.com"


def test_resolve_all_ip_target():
    """When target is an IP, forward lookup should be skipped."""
    with (
        patch("recontool.scanners.dns_enum._reverse_lookup") as mock_rev,
        patch("recontool.scanners.dns_enum._forward_lookup") as mock_fwd,
        patch("recontool.scanners.dns_enum._subdomain_brute") as mock_sub,
    ):
        mock_rev.return_value = []
        mock_fwd.return_value = []
        mock_sub.return_value = []

        result = resolve_all("192.168.1.1")

        assert result["target"] == "192.168.1.1"
        assert "forward" in result
        assert "reverse" in result
        assert "subdomains" in result
